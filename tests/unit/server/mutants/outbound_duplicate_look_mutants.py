#!/usr/bin/env python3
"""Mutation suite for the duplicate look of a delivered class C request: the request store's
migration 7 (the send count, the look's columns, their checks and the partial index), the send
count of `record_send_intent` and `settle`, the pick `next_duplicate_look` (what is given, in which
order, what an overdue look and an excluded connection do, the fence) and the one guarded write
`record_duplicate_step` (the three kinds of step, each guard, the cap, the fence, the columns it
leaves alone); the sender's look (when a pass looks, the interval, the pass limits, the shared
send-time checks, the holds and denials, the read, the row totals, the audit row before the store
step, the metric, and that a look never writes to a request); and the constants of the look.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test (the request store and the sender) and the test files
that judge them (the store's and the sender's duplicate look cases, and the request's own case of
the constants) are
compiled with the compile commands of an existing build directory, the runner's own main, and
linked against that build's libraries; only those objects come from the copy. A mutant patched in a
header recompiles every object of the copy. The real files are only ever read: their SHA-256 is
checked before and after.

Each mutant names the suites that can kill it, and the binary runs only the cases of those files
that carry the tags of the suite (the case filter below). The baseline is run with the same
filter, so a mutant's case count is compared with the baseline's count for the SAME filter.

  * The unmodified copy (baseline) must pass, run at least one case per filter and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill. The test case each mutant is expected to be killed by
    is named in the list below and printed with its verdict; a mutant killed by another case is
    still killed, and the name is then the one to fix.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set whenever a selected mutant (or
the baseline) runs the store suite (docs/postgres-store-playbook.md step 7); without it those
cases skip, and a mutant would survive by skipping.

Not a meson test: it is run by hand, one C++ build at a time:
  YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 -I <this file> --build DIR --report FILE

usage: outbound_duplicate_look_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                           [--baseline-only] [--check-anchors] [--list]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count for each suite,
                    and stop (no mutant). Run it as soon as the suite is written or changed,
                    before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 -I \\
                        tests/unit/server/mutants/outbound_duplicate_look_mutants.py \\
                        --build build-linux --baseline-only --report FILE
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR, and so is a patch
                    that changes nothing). Needs no --build.
  --list            no build: print each mutant with its suites and expected test case.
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

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request_store", "outbound_sender"))

# suite name -> (test file, case filter). The sender's filter selects the cases of its file
# only; the store's also selects one case of test_outbound_request.cpp (see TESTS).
SUITES = {
    "store": ("test_outbound_request_store_duplicate", "[outbound_request][outbound_duplicate]"),
    "sender": ("test_outbound_sender_duplicate", "[outbound_sender][outbound_duplicate]"),
}
# The store's filter also selects the one case of test_outbound_request.cpp that carries the same
# pair of tags (the result names and the constants), which is compiled with it.
TESTS = ("tests/unit/test_runner_main.cpp", "tests/unit/server/test_outbound_request.cpp") + tuple(
    f"tests/unit/server/{SUITES[k][0]}.cpp" for k in ("store", "sender"))

STORE_CPP = "outbound_request_store.cpp"
SENDER_CPP = "outbound_sender.cpp"
REQUEST_HPP = "outbound_request.hpp"

# The test cases the mutants are expected to be killed by. "R" is test_outbound_request.cpp, "S" the
# store's file, "D" the sender's.
T_R_CONSTANTS = ("duplicate look: the result names are closed and the constants fit together")

T_S_MIGRATION = ("request store[pg]: migration v7 adds the duplicate look columns, their checks and "
                 "the partial index")
T_S_CHECKS = ("request store[pg]: the table refuses a send count below zero, a generation below one, "
              "rows below zero and a result outside the three")
T_S_V6 = ("request store[pg]: migration 7 on a table with rows keeps them, with no send count, and "
          "the look gives none of them")
T_S_SOUND = ("request store[pg]: a store that lost the look's index or one of its checks stays "
             "closed")
T_S_COUNT1 = ("request store[pg]: a send claim that stores a check delay counts one send, once, "
              "and a send that ended as not sent gives it back")
T_S_COUNT2 = ("request store[pg]: a send with no check delay counts nothing, and a not-sent settle "
              "gives back only what a send with a delay took")
T_S_GIVEN = ("request store[pg]: only a delivered request sent at least twice, with no result, no "
             "duplicate and an hour behind it, is given")
T_S_ORDER = ("request store[pg]: the looks come in the order they fall due, and `dup_next_at` "
             "replaces the hour")
T_S_FIELDS = ("request store[pg]: the look carries the request without its variables, the "
              "generation to read, the rows so far and the end time")
T_S_EXCLUDED = ("request store[pg]: a connection that is excluded or has a request in sending is "
                "not given, except for a look that is past its limit")
T_S_BADROW = ("request store[pg]: a request with a look row the schema does not allow is an "
              "error, as an unreadable claim is")
T_S_DEFER = ("request store[pg]: a deferred look waits the longer of the delay, a quarter of the "
             "request's age and fifteen minutes, and never past the end")
T_S_ADVANCE = ("request store[pg]: an advance moves to the next generation, never past the "
               "request's, with the rows so far, due at once")
T_S_FINISH = ("request store[pg]: a finish stores the result once, and a duplicate also sets "
              "duplicate_found")
T_S_UNMOVED = ("request store[pg]: a step changes the look's own columns and the flag only, and the "
               "last change time stays the delivery")
T_S_REFUSED = ("request store[pg]: a step is refused, and changes nothing, once the request is "
               "not delivered, has a result or a duplicate, or is for another generation")
T_S_SHAPES = ("request store[pg]: a step with fields that do not fit its kind, an id that is not "
              "an id or a number out of range is refused")
T_S_FENCE = ("request store[pg]: both calls are under the epoch fence, and a new leader replaces "
             "the old one")
T_S_RACE = "request store[pg]: callers making the same step at once store it once"
T_S_CLOSED = "request store: a closed store answers both look calls as unavailable"

T_D_READS = ("duplicate look: it reads once per generation, each with its own key, and only reads")
T_D_ADD = "duplicate look: the rows of every generation add up"
T_D_CARRY = "duplicate look: a look that was advanced carries its rows to the next generation"
T_D_FIRST = "duplicate look: a pass attempted something first, so it looks at nothing"
T_D_INTERVAL = "duplicate look: one vendor read per interval, and the pass ends after it"
T_D_OVERDUE = ("duplicate look: an overdue look still ends while the interval has not passed, and "
               "reads nothing")
T_D_LIMIT = ("duplicate look: a pass examines at most the limit and reads nothing for held looks")
T_D_LEAD = "duplicate look: no pass runs without leadership or after a stop"
T_D_CHECKS = ("duplicate look: a send-time check that holds defers the look and reads nothing, "
              "one that denies ends it with the refusal's name")
T_D_UNDECIDED = "duplicate look: an answer that decides nothing defers the same generation"
T_D_THROW = "duplicate look: an exception in the read defers the look and counts a failure"
T_D_HOLDS = "duplicate look: a 429, a 401 and a Retry-After hold as for a check"
T_D_CIRCUIT = ("duplicate look: five failed reads open the circuit, which then holds the look "
               "back")
T_D_RELEASE = ("duplicate look: a quota unit and a breaker permit are given back on every exit "
               "before the read")
T_D_AUDIT = ("duplicate look: a failed audit row before the read means no read, after it no "
             "result")
T_D_STEP = "duplicate look: a step that is refused, fails or loses leadership counts nothing"
T_D_METRICS = ("duplicate look: the series are seeded at zero and count what each look "
               "came to")
T_S_COLUMN = "request store[pg]: a store that lost the column of the next step stays closed"
T_S_OVERDUE_FIRST = ("request store[pg]: an overdue look comes before a look that is due and not "
                     "overdue, even when a step set the overdue one's time far ahead")
T_S_KEEPS_ROWS = ("request store[pg]: a defer or a finish keeps the row seen in the earlier "
                  "generations")
T_D_NO_EFFECT = ("duplicate look: the pass ends after an exit that read nothing when its step did "
                 "not take effect")
T_D_BEFORE_ROW = ("duplicate look: a stop, lost leadership or no time left before the attempt row "
                  "means no attempt row and no read")
T_D_QUOTA_HELD = ("duplicate look: a quota group that is held defers the look at admission and "
                  "counts no quota deferral")
T_D_GONE = "duplicate look: a connection that is gone drops its cached access token"
T_D_TOKEN = "duplicate look: a refused access token, or a token the vendor rejects"
T_D_STATUS = "duplicate look: a read counts its status class and moves no series of requests"
T_D_PACED = ("duplicate look: a look held by the pacer waits the rest of the spacing, rounded up, "
             "and a read starts the spacing")
T_D_LONG_WAIT = ("duplicate look: a wait longer than the whole limit is cut to it, and the looks "
                 "behind go on")
T_D_CLIENT = ("duplicate look: the read carries the identity of a connection that names a client "
              "certificate, and a key that cannot be read defers the look")
T_D_SPENT = "duplicate look: a quota unit of a read that was not answered stays spent"
T_D_ERROR_LINE = "duplicate look: only a duplicate is an error line"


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


FN_END = "\n    }\n"  # the end of a member function written inside a class (4 spaces)

# The statement of the send count in the settle: three pieces of one SQL text.
SETTLE_COUNT_WHEN = ("effect_sends = effect_sends - CASE WHEN $4 = '\" +\n"
                     "            std::string{reason::kNotSent} +\n"
                     "            \"' AND NOT claim_is_probe AND probe_delay_s IS NOT NULL AND "
                     "effect_sends > 0 THEN 1 \"")
PICK_FILTER = "\"r.state = 'delivered' AND r.effect_sends >= 2 AND r.dup_result IS NULL AND NOT \""
STEP_GUARD_TAIL = "\"NULL AND NOT r.duplicate_found AND r.dup_generation = $6::integer AND \" +"
STEP_SHAPE_DEFER = ("        fits = fits && step.delay.count() >= 0 && step.delay <= "
                    "kDuplicateLookLimit &&\n"
                    "               step.rows == 0 && !step.result;")
STEP_SHAPE_ADVANCE = ("        fits = fits && step.delay.count() == 0 && step.rows >= 0 && "
                      "step.rows <= 1 && !step.result;")
STEP_SHAPE_FINISH = ("        fits = fits && step.delay.count() == 0 && step.rows == 0 && "
                     "step.result.has_value();")
FINISH_AUDIT_HEAD = ("        if (!audit(kDuplicateAction, result == DuplicateResult::Clear ? "
                     "\"success\" : \"recorded\",\n"
                     "                   look_detail(name, generations, rows, why))) {")
FINISH_AUDIT_CALL = ("audit(kDuplicateAction, result == DuplicateResult::Clear ? \"success\" : "
                     "\"recorded\",\n"
                     "                   look_detail(name, generations, rows, why))")
PASS_RUN = "        const LookExit exit = run.run_look();"
PASS_READ_RETURN = ("        if (exit == LookExit::Read) {\n"
                    "            note_look_read(now());\n"
                    "            return;\n"
                    "        }\n")
PASS_HALT_RETURN = ("        if (exit == LookExit::Halt)\n"
                    "            return;\n")

# name, suites that can kill it, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # --- the constants and the result names (outbound_request.hpp) ---
    # 01 a look is due half an hour after the delivery
    ("01-constant-delay-is-half-an-hour", ("store",), T_R_CONSTANTS + "; " + T_S_GIVEN, [
        (REQUEST_HPP, replace_once("kDuplicateLookDelay{60 * 60};", "kDuplicateLookDelay{30 * 60};"))]),
    # 02 a look ends six days after the delivery
    ("02-constant-limit-is-six-days", ("store",), T_R_CONSTANTS + "; " + T_S_DEFER, [
        (REQUEST_HPP, replace_once("kDuplicateLookLimit{7 * 24 * 60 * 60};",
                                   "kDuplicateLookLimit{6 * 24 * 60 * 60};"))]),
    # 03 a look that decided nothing waits a minute (the store's wait is the longer of this and a
    # quarter of the age, so only a request younger than an hour shows it)
    ("03-constant-retry-is-a-minute", ("store", "sender"),
     T_R_CONSTANTS + "; " + T_S_DEFER, [
        (REQUEST_HPP, replace_once("kDuplicateLookRetry{15 * 60};", "kDuplicateLookRetry{60};"))]),
    # 04 one vendor read in a second
    ("04-constant-interval-is-a-second", ("store", "sender"), T_R_CONSTANTS + "; " + T_D_INTERVAL, [
        (REQUEST_HPP, replace_once("kDuplicateLookInterval{10};", "kDuplicateLookInterval{1};"))]),
    # 05 the result name of a duplicate is spelled another way (the table refuses it)
    ("05-result-name-of-a-duplicate-is-misspelled", ("store",),
     T_R_CONSTANTS + "; " + T_S_FINISH, [
        (REQUEST_HPP, replace_once('    case DuplicateResult::Duplicate:\n        return "duplicate";',
                                   '    case DuplicateResult::Duplicate:\n        return "duplicates";'))]),

    # --- migration 7 and the schema probe (outbound_request_store.cpp) ---
    # 06 a request has two sends from the start
    ("06-migration-send-count-defaults-to-two", ("store",), T_S_MIGRATION + "; " + T_S_V6, [
        (STORE_CPP, replace_once(
            '"ALTER TABLE request ADD COLUMN effect_sends INTEGER NOT NULL DEFAULT 0 "',
            '"ALTER TABLE request ADD COLUMN effect_sends INTEGER NOT NULL DEFAULT 2 "'))]),
    # 07 the table accepts a send count below zero
    ("07-migration-send-count-check-allows-negative", ("store",), T_S_CHECKS, [
        (STORE_CPP, replace_once('"CONSTRAINT request_effect_sends_nonneg CHECK (effect_sends >= 0);"',
                                 '"CONSTRAINT request_effect_sends_nonneg CHECK (effect_sends >= -5);"'))]),
    # 08 the table accepts a generation below one
    ("08-migration-generation-check-allows-zero", ("store",), T_S_CHECKS, [
        (STORE_CPP, replace_once('"CONSTRAINT request_dup_generation_positive CHECK (dup_generation >= 1);"',
                                 '"CONSTRAINT request_dup_generation_positive CHECK (dup_generation >= 0);"'))]),
    # 09 the table accepts rows below zero
    ("09-migration-rows-check-allows-negative", ("store",), T_S_CHECKS, [
        (STORE_CPP, replace_once('"CONSTRAINT request_dup_rows_nonneg CHECK (dup_rows >= 0);"',
                                 '"CONSTRAINT request_dup_rows_nonneg CHECK (dup_rows >= -5);"'))]),
    # 10 the table accepts a result outside the three
    ("10-migration-result-check-allows-another-result", ("store",), T_S_CHECKS, [
        (STORE_CPP, replace_once('"(\'clear\',\'duplicate\',\'not_checked\'));"',
                                 '"(\'clear\',\'duplicate\',\'not_checked\',\'other\'));"'))]),
    # 11 the index serves a request sent once as well
    ("11-migration-index-takes-a-request-sent-once", ("store",), T_S_MIGRATION, [
        (STORE_CPP, replace_once('"WHERE state = \'delivered\' AND effect_sends >= 2 AND dup_result IS NULL "',
                                 '"WHERE state = \'delivered\' AND effect_sends >= 1 AND dup_result IS NULL "'))]),
    # 12 the index keeps the requests that carry a duplicate
    ("12-migration-index-keeps-a-request-with-a-duplicate", ("store",), T_S_MIGRATION, [
        (STORE_CPP, replace_once('"AND NOT duplicate_found;";', '"AND true;";'))]),
    # 13 the index is on another column
    ("13-migration-index-is-on-the-id", ("store",), T_S_MIGRATION, [
        (STORE_CPP, replace_once('"CREATE INDEX request_duplicate_look_idx ON request (updated_at) "',
                                 '"CREATE INDEX request_duplicate_look_idx ON request (id) "'))]),
    # 14 the schema probe does not count the four checks
    ("14-schema-probe-does-not-count-the-checks", ("store",), T_S_SOUND, [
        (STORE_CPP, in_region('"the duplicate look constraints are missing or not validated"',
                              "request_dup_result_known')\")", "(count(*) = 4)::int",
                              "(count(*) >= 0)::int"))]),
    # 15 the schema probe does not look for the index
    ("15-schema-probe-does-not-look-for-the-index", ("store",), T_S_SOUND, [
        (STORE_CPP, in_region('"the duplicate look index is missing"', "'%effect_sends%'\");",
                              '"SELECT count(*) FROM pg_index i JOIN',
                              '"SELECT 1 + 0 * count(*) FROM pg_index i JOIN'))]),
    # 16 the column check does not know the time of the next step
    ("16-schema-probe-does-not-check-the-next-step-column", ("store",), T_S_COLUMN, [
        (STORE_CPP, replace_once("constexpr std::array<ColumnSpec, 59> kColumns{{",
                                 "constexpr std::array<ColumnSpec, 58> kColumns{{")),
        (STORE_CPP, replace_once('    {"request", "dup_next_at", "timestamp with time zone"},\n', ""))]),

    # --- the send count (outbound_request_store.cpp) ---
    # 17 a send claim with a delay counts nothing
    ("17-intent-counts-no-send", ("store",), T_S_COUNT1, [
        (STORE_CPP, replace_once('"$3::integer IS NOT NULL THEN 1 ELSE 0 END "',
                                 '"$3::integer IS NOT NULL THEN 0 ELSE 0 END "'))]),
    # 18 the claim of a check counts as a send
    ("18-intent-counts-a-check", ("store",), T_S_COUNT1, [
        (STORE_CPP, replace_once('"effect_sends = r.effect_sends + CASE WHEN NOT r.claim_is_probe AND "',
                                 '"effect_sends = r.effect_sends + CASE WHEN true AND "'))]),
    # 19 a send with no delay (any class but C) counts as a send
    ("19-intent-counts-a-send-with-no-delay", ("store",), T_S_COUNT2, [
        (STORE_CPP, replace_once('"$3::integer IS NOT NULL THEN 1 ELSE 0 END "',
                                 '"true THEN 1 ELSE 0 END "'))]),
    # 20 a send that ended as not sent keeps its count
    ("20-settle-never-gives-the-count-back", ("store",), T_S_COUNT1, [
        (STORE_CPP, replace_once('AND effect_sends > 0 THEN 1 "', 'AND effect_sends > 0 THEN 0 "'))]),
    # 21 whatever the result, the count goes back
    ("21-settle-gives-the-count-back-for-any-result", ("store",), T_S_COUNT2, [
        (STORE_CPP, replace_once(SETTLE_COUNT_WHEN,
                                 "effect_sends = effect_sends - CASE WHEN true AND NOT "
                                 "claim_is_probe AND probe_delay_s IS NOT NULL AND effect_sends > 0 "
                                 "THEN 1 \""))]),
    # 22 a send that stored no delay gives back a count it did not take
    ("22-settle-gives-the-count-back-without-a-stored-delay", ("store",), T_S_COUNT2, [
        (STORE_CPP, replace_once("AND NOT claim_is_probe AND probe_delay_s IS NOT NULL AND effect_sends > 0",
                                 "AND NOT claim_is_probe AND effect_sends > 0"))]),
    # 23 the count is given back below zero
    ("23-settle-gives-the-count-back-below-zero", ("store",), T_S_COUNT2, [
        (STORE_CPP, replace_once("AND probe_delay_s IS NOT NULL AND effect_sends > 0 THEN 1 ",
                                 "AND probe_delay_s IS NOT NULL THEN 1 "))]),

    # --- next_duplicate_look (outbound_request_store.cpp) ---
    # 24 a request sent once is given
    ("24-pick-takes-a-request-sent-once", ("store",), T_S_GIVEN, [
        (STORE_CPP, replace_once(PICK_FILTER, PICK_FILTER.replace("effect_sends >= 2", "effect_sends >= 1")))]),
    # 25 a look that has finished is given again
    ("25-pick-takes-a-finished-look", ("store",), T_S_GIVEN, [
        (STORE_CPP, replace_once(PICK_FILTER, PICK_FILTER.replace("AND r.dup_result IS NULL", "")))]),
    # 26 a request with a duplicate recorded is given
    ("26-pick-takes-a-request-with-a-duplicate", ("store",), T_S_GIVEN, [
        (STORE_CPP, replace_once('AND NOT "\n        "r.duplicate_found AND ("', 'AND "\n        "true AND ("'))]),
    # 27 a request in another state is given
    ("27-pick-takes-a-request-in-another-state", ("store",), T_S_GIVEN, [
        (STORE_CPP, replace_once(PICK_FILTER, PICK_FILTER.replace("r.state = 'delivered'", "r.state IS NOT NULL")))]),
    # 28 the time a step set is not read: the hour counts
    ("28-pick-ignores-the-time-a-step-set", ("store",), T_S_GIVEN, [
        (STORE_CPP, replace_once('return "COALESCE(r.dup_next_at, r.updated_at + make_interval(secs => " +',
                                 'return "COALESCE(NULL::timestamptz, r.updated_at + make_interval(secs => " +'))]),
    # 29 an overdue look is held back like any other when its connection is busy or excluded
    ("29-pick-gives-an-overdue-look-no-exemption", ("store",), T_S_EXCLUDED, [
        (STORE_CPP, replace_once('" <= now() OR (r.connection_id <> ALL($1::bigint[]) AND NOT EXISTS (SELECT 1 FROM "',
                                 '" <= now() AND false OR (r.connection_id <> ALL($1::bigint[]) AND NOT EXISTS (SELECT 1 FROM "'))]),
    # 30 an excluded connection is given
    ("30-pick-ignores-the-excluded-connections", ("store",), T_S_EXCLUDED, [
        (STORE_CPP, replace_once("(r.connection_id <> ALL($1::bigint[]) AND NOT EXISTS",
                                 "((r.connection_id <> ALL($1::bigint[]) OR true) AND NOT EXISTS"))]),
    # 31 a connection with a request in sending is given
    ("31-pick-ignores-a-connection-that-is-sending", ("store",), T_S_EXCLUDED, [
        (STORE_CPP, replace_once("\"'sending'))) AND \" +", "\"'sending' AND false))) AND \" +"))]),
    # 32 a caller that is not the leader gets a look
    ("32-pick-has-no-fence", ("store",), T_S_FENCE, [
        (STORE_CPP, replace_once('fence_sql(fence) + " ORDER BY LEAST(" + due',
                                 'std::string{"true"} + " ORDER BY LEAST(" + due'))]),
    # 33 the latest look comes first
    ("33-pick-orders-the-latest-first", ("store",), T_S_ORDER, [
        (STORE_CPP, replace_once('"), r.id LIMIT 1"', '") DESC, r.id LIMIT 1"'))]),
    # 34 the end of the limit is not in the order: an overdue look with a later step time waits
    # behind the looks that are due
    ("34-pick-orders-by-the-step-time-alone", ("store",), T_S_OVERDUE_FIRST, [
        (STORE_CPP, replace_once('" ORDER BY LEAST(" + due + ", " + ends + "), r.id LIMIT 1"',
                                 '" ORDER BY (" + due + "), r.id LIMIT 1"'))]),
    # 35 more than one look is read
    ("35-pick-reads-every-due-look", ("store",), T_S_ORDER, [
        (STORE_CPP, replace_once('"), r.id LIMIT 1"', '"), r.id"'))]),
    # 36 no look is ever overdue
    ("36-pick-never-reports-a-look-overdue", ("store",), T_S_EXCLUDED, [
        (STORE_CPP, replace_once('" <= now()), r.dup_generation, r.dup_rows FROM',
                                 '" <= now() AND false), r.dup_generation, r.dup_rows FROM'))]),
    # 37 the end time is the time the look falls due
    ("37-pick-gives-the-due-time-as-the-end", ("store",), T_S_FIELDS + "; " + T_S_EXCLUDED, [
        (STORE_CPP, replace_once('"SELECT " + record_columns(false) + ", " + ms(ends.c_str())',
                                 '"SELECT " + record_columns(false) + ", " + ms(due.c_str())'))]),
    # 38 a look at a generation the request never reached is given
    ("38-pick-accepts-a-generation-past-the-request", ("store",), T_S_BADROW, [
        (STORE_CPP, replace_once("*generation > record->generation || ", ""))]),
    # 39 a look with two rows seen before its generation is given
    ("39-pick-accepts-more-than-one-row-seen", ("store",), T_S_BADROW, [
        (STORE_CPP, replace_once("*rows < 0 || *rows > 1)", "*rows < 0)"))]),
    # 40 a closed store is not counted
    ("40-pick-of-a-closed-store-is-not-counted", ("store",), T_S_CLOSED, [
        (STORE_CPP, replace_once(
            "        count_degrade(metrics_, kReasonStoreNotOpen);\n"
            "        return std::unexpected(Error::Unavailable);\n"
            "    }\n"
            "    std::vector<std::string> excluded_text;\n"
            "    excluded_text.reserve(excluded_connections.size());\n"
            "    for (const std::int64_t id : excluded_connections)\n"
            "        excluded_text.push_back(std::to_string(id));\n"
            "    const std::vector<std::string_view> excluded_views(excluded_text.begin(), "
            "excluded_text.end());\n"
            "    const std::string excluded_array = pg::to_text_array(excluded_views);\n"
            "    auto lease",
            "        return std::unexpected(Error::Unavailable);\n"
            "    }\n"
            "    std::vector<std::string> excluded_text;\n"
            "    excluded_text.reserve(excluded_connections.size());\n"
            "    for (const std::int64_t id : excluded_connections)\n"
            "        excluded_text.push_back(std::to_string(id));\n"
            "    const std::vector<std::string_view> excluded_views(excluded_text.begin(), "
            "excluded_text.end());\n"
            "    const std::string excluded_array = pg::to_text_array(excluded_views);\n"
            "    auto lease"))]),

    # --- record_duplicate_step: the guards of the one write (outbound_request_store.cpp) ---
    # 41 a step is stored for a request that is no longer delivered
    ("41-step-ignores-the-state", ("store",), T_S_REFUSED, [
        (STORE_CPP, replace_once("'duplicate') WHERE r.id = $1::uuid AND r.state = 'delivered' AND r.dup_result IS \"",
                                 "'duplicate') WHERE r.id = $1::uuid AND r.state IS NOT NULL AND r.dup_result IS \""))]),
    # 42 a step is stored for a look that has finished
    ("42-step-ignores-a-finished-look", ("store",), T_S_REFUSED + "; " + T_S_FINISH, [
        (STORE_CPP, replace_once("AND r.state = 'delivered' AND r.dup_result IS \"",
                                 "AND r.state = 'delivered' AND (r.dup_result IS \"")),
        (STORE_CPP, replace_once(STEP_GUARD_TAIL, STEP_GUARD_TAIL.replace('"NULL AND', '"NULL OR true) AND', 1)))]),
    # 43 a step is stored for a request that has a duplicate
    ("43-step-ignores-a-duplicate-found", ("store",), T_S_REFUSED, [
        (STORE_CPP, replace_once(STEP_GUARD_TAIL, STEP_GUARD_TAIL.replace("NOT r.duplicate_found", "true")))]),
    # 44 a step for another generation is stored
    ("44-step-ignores-the-generation", ("store",), T_S_REFUSED + "; " + T_S_ADVANCE + "; " + T_S_RACE, [
        (STORE_CPP, replace_once("AND r.dup_generation = $6::integer AND \" +",
                                 "AND $6::integer IS NOT NULL AND \" +"))]),
    # 45 a caller that is not the leader stores a step
    ("45-step-has-no-fence", ("store",), T_S_FENCE, [
        (STORE_CPP, replace_once('$6::integer AND " +\n            fence_sql(fence) + " RETURNING r.id";',
                                 '$6::integer AND " +\n            std::string{"true"} + " RETURNING r.id";'))]),
    # 46 a step that matched nothing is answered as stored
    ("46-step-answers-stored-whatever-matched", ("store",), T_S_REFUSED, [
        (STORE_CPP, replace_once('"duplicate step failed", fault);\n        if (!rows)\n            return false;\n'
                                 "        stored = *rows == 1;",
                                 '"duplicate step failed", fault);\n        if (!rows)\n            return false;\n'
                                 "        stored = true;"))]),
    # --- record_duplicate_step: the three kinds ---
    # 47 a defer waits no quarter of the request's age
    ("47-defer-ignores-the-age-of-the-request", ("store",), T_S_DEFER, [
        (STORE_CPP, replace_once('"::double precision, (EXTRACT(EPOCH FROM (now() - r.updated_at)) / "\n'
                                 '            "4)::double precision)), " +',
                                 '"::double precision, 0::double precision)), " +'))]),
    # 48 a defer waits no longer than the least wait, whatever delay the caller asks for
    ("48-defer-ignores-the-delay-asked-for", ("store",), T_S_DEFER, [
        (STORE_CPP, replace_once("GREATEST($3::double precision, \" +",
                                 "GREATEST(($3::double precision * 0), \" +"))]),
    # 49 a defer may wait past the end of the limit
    ("49-defer-is-not-capped-at-the-end", ("store",), T_S_DEFER, [
        (STORE_CPP, replace_once('            duplicate_end_sql() +\n            ") WHEN \'advance\'',
                                 '            std::string{"(now() + interval \'100 years\')"} +\n'
                                 '            ") WHEN \'advance\''))]),
    # 50 an advance is not due at once
    ("50-advance-is-not-due-at-once", ("store",), T_S_ADVANCE, [
        (STORE_CPP, replace_once("\") WHEN 'advance' THEN now() ELSE r.dup_next_at END, \"",
                                 "\") WHEN 'advance' THEN r.dup_next_at ELSE r.dup_next_at END, \""))]),
    # 51 an advance moves past the request's own last generation
    ("51-advance-is-not-capped-at-the-request", ("store",), T_S_ADVANCE, [
        (STORE_CPP, replace_once('THEN LEAST(r.dup_generation + 1, "\n            "r.generation) ELSE r.dup_generation END, "',
                                 'THEN (r.dup_generation + 1) ELSE r.dup_generation END, "'))]),
    # 52 an advance does not store the rows seen
    ("52-advance-does-not-store-the-rows", ("store",), T_S_ADVANCE + "; " + T_S_FIELDS, [
        (STORE_CPP, replace_once("THEN $4::integer ELSE r.dup_rows END, \"",
                                 "THEN r.dup_rows + 0 * $4::integer ELSE r.dup_rows END, \""))]),
    # 53 a defer or a finish writes the rows of its own step over those seen (a defer after an
    # advance forgets the row seen in the earlier generations)
    ("53-defer-and-finish-overwrite-the-rows-seen", ("store",), T_S_KEEPS_ROWS, [
        (STORE_CPP, replace_once("THEN $4::integer ELSE r.dup_rows END, \"",
                                 "THEN $4::integer ELSE $4::integer END, \""))]),
    # 54 a finish does not store its result
    ("54-finish-does-not-store-the-result", ("store",), T_S_FINISH, [
        (STORE_CPP, replace_once("THEN $5::text ELSE r.dup_result END, \"",
                                 "THEN r.dup_result ELSE r.dup_result END, \""))]),
    # 55 a finish with a duplicate does not set duplicate_found
    ("55-finish-with-a-duplicate-does-not-set-duplicate-found", ("store",), T_S_FINISH, [
        (STORE_CPP, replace_once("\"'duplicate') WHERE r.id = $1::uuid", "\"'never_found') WHERE r.id = $1::uuid"))]),
    # 56 every finish sets duplicate_found
    ("56-finish-with-a-clear-sets-duplicate-found", ("store",), T_S_FINISH, [
        (STORE_CPP, replace_once("\"'duplicate') WHERE r.id = $1::uuid", "\"$5::text) WHERE r.id = $1::uuid"))]),
    # --- record_duplicate_step: the columns a step leaves alone ---
    # 57 a step moves the last change time, and with it the retention windows
    ("57-step-moves-the-last-change-time", ("store",), T_S_UNMOVED, [
        (STORE_CPP, replace_once('"UPDATE outbound_request_store.request r SET dup_next_at = CASE $2::text WHEN \'defer\' "',
                                 '"UPDATE outbound_request_store.request r SET updated_at = now(), dup_next_at = CASE $2::text WHEN \'defer\' "'))]),
    # 58 a step clears the flag that owes an audit row
    ("58-step-clears-the-audit-flag", ("store",), T_S_UNMOVED, [
        (STORE_CPP, replace_once('"UPDATE outbound_request_store.request r SET dup_next_at = CASE $2::text WHEN \'defer\' "',
                                 '"UPDATE outbound_request_store.request r SET audit_owed = false, dup_next_at = CASE $2::text WHEN \'defer\' "'))]),
    # --- record_duplicate_step: what is refused before any SQL ---
    # 59 a defer may carry rows
    ("59-defer-may-carry-rows", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_DEFER, STEP_SHAPE_DEFER.replace("step.rows == 0 && ", "")))]),
    # 60 a defer may carry a result
    ("60-defer-may-carry-a-result", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_DEFER, STEP_SHAPE_DEFER.replace(" && !step.result;", ";")))]),
    # 61 a defer may carry a negative delay
    ("61-defer-may-carry-a-negative-delay", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_DEFER, STEP_SHAPE_DEFER.replace("step.delay.count() >= 0 && ", "")))]),
    # 62 a defer may carry a delay past the limit
    ("62-defer-may-carry-a-delay-past-the-limit", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_DEFER, STEP_SHAPE_DEFER.replace("step.delay <= kDuplicateLookLimit &&", "")))]),
    # 63 an advance may carry a delay
    ("63-advance-may-carry-a-delay", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_ADVANCE, STEP_SHAPE_ADVANCE.replace("step.delay.count() == 0 && ", "")))]),
    # 64 an advance may carry two rows
    ("64-advance-may-carry-two-rows", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_ADVANCE, STEP_SHAPE_ADVANCE.replace("step.rows <= 1 && ", "")))]),
    # 65 an advance may carry a result
    ("65-advance-may-carry-a-result", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_ADVANCE, STEP_SHAPE_ADVANCE.replace(" && !step.result;", ";")))]),
    # 66 a finish may carry rows
    ("66-finish-may-carry-rows", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_FINISH, STEP_SHAPE_FINISH.replace("step.rows == 0 && ", "")))]),
    # 67 a finish may carry a delay
    ("67-finish-may-carry-a-delay", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once(STEP_SHAPE_FINISH, STEP_SHAPE_FINISH.replace("step.delay.count() == 0 && ", "")))]),
    # 68 a generation below one reaches the SQL
    ("68-step-may-name-a-generation-below-one", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once("    bool fits = step.generation >= 1;", "    bool fits = true;"))]),
    # 69 a step of a kind that is none of the three is stored as a defer
    ("69-step-of-an-unknown-kind-is-stored", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once("    else\n        fits = false;\n    if (!fits)",
                                 "    else\n        fits = true;\n    if (!fits)"))]),
    # 70 an id that is not an id reaches the SQL (and fails there, as another error)
    ("70-step-id-is-not-checked", ("store",), T_S_SHAPES, [
        (STORE_CPP, replace_once("    if (!is_uuid_text(id))\n        return std::unexpected(Error::BadId);\n"
                                 "    // Each kind carries only its own fields",
                                 "    // Each kind carries only its own fields"))]),

    # --- the pass: when a look is made (outbound_sender.cpp) ---
    # 71 a pass that attempted something also looks
    ("71-pass-looks-after-real-work-too", ("sender",), T_D_FIRST, [
        (SENDER_CPP, replace_once("    if (attempted == 0)\n        duplicate_pass();\n    return attempted;",
                                  "    duplicate_pass();\n    return attempted;"))]),
    # 72 a pass that looked says it attempted something
    ("72-pass-counts-a-look-as-an-attempt", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("    if (attempted == 0)\n        duplicate_pass();\n    return attempted;",
                                  "    if (attempted == 0) {\n        duplicate_pass();\n        return 1;\n    }\n"
                                  "    return attempted;"))]),
    # 73 a pass examines one look more than its limit
    ("73-pass-examines-one-look-too-many", ("sender",), T_D_LIMIT, [
        (SENDER_CPP, replace_once("examined < kMaxLooksPerPass", "examined <= kMaxLooksPerPass"))]),
    # 74 a pass looks after a stop
    ("74-pass-ignores-a-stop", ("sender",), T_D_LEAD, [
        (SENDER_CPP, replace_once("        if ((deps_.stop_requested && deps_.stop_requested()) ||\n"
                                  "            !(deps_.leader_ok && deps_.leader_ok()))\n            return;",
                                  "        if (!(deps_.leader_ok && deps_.leader_ok()))\n            return;"))]),
    # 75 a pass looks without leadership
    ("75-pass-ignores-lost-leadership", ("sender",), T_D_LEAD, [
        (SENDER_CPP, replace_once("        if ((deps_.stop_requested && deps_.stop_requested()) ||\n"
                                  "            !(deps_.leader_ok && deps_.leader_ok()))\n            return;",
                                  "        if (deps_.stop_requested && deps_.stop_requested())\n            return;"))]),
    # 76 a look that is not overdue is held to the interval, and so is an overdue one
    ("76-pass-holds-an-overdue-look-to-the-interval", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once("if (!look.overdue && !look_read_allowed(started))",
                                  "if (!look_read_allowed(started))"))]),
    # 77 no look is held to the interval
    ("77-pass-has-no-interval", ("sender",), T_D_INTERVAL, [
        (SENDER_CPP, replace_once("if (!look.overdue && !look_read_allowed(started))",
                                  "if (false && !look.overdue && !look_read_allowed(started))"))]),
    # 78 the interval is over a moment too late
    ("78-interval-is-over-only-after-it", ("sender",), T_D_INTERVAL, [
        (SENDER_CPP, replace_once("at - *last_look_read_ >= kDuplicateLookInterval",
                                  "at - *last_look_read_ > kDuplicateLookInterval"))]),
    # 79 a read is not noted: the next look reads at once
    ("79-pass-does-not-note-its-read", ("sender",), T_D_INTERVAL, [
        (SENDER_CPP, replace_once(PASS_READ_RETURN, "        if (exit == LookExit::Read) {\n            return;\n        }\n"))]),
    # 80 the pass goes on after a read
    ("80-pass-goes-on-after-a-read", ("sender",), T_D_INTERVAL, [
        (SENDER_CPP, replace_once(PASS_READ_RETURN, "        if (exit == LookExit::Read) {\n"
                                  "            note_look_read(now());\n        }\n"))]),
    # 81 the pass goes on after a store call that failed or a step that did not apply
    ("81-pass-goes-on-after-a-halt", ("sender",), T_D_AUDIT, [
        (SENDER_CPP, replace_once(PASS_HALT_RETURN,
                                  "        if (exit == LookExit::Halt)\n            static_cast<void>(exit);\n"))]),
    # 82 the look is asked for with no connection left out
    ("82-pass-leaves-no-connection-out", ("sender",), T_D_HOLDS + "; " + T_D_CIRCUIT, [
        (SENDER_CPP, replace_once("const std::vector<std::int64_t> excluded = excluded_connections(*f, started);",
                                  "const std::vector<std::int64_t> excluded{};"))]),
    # 83 the list leaves out no connection whose quota group a throttle holds
    ("83-excluded-list-has-no-held-quota-group", ("sender",), T_D_HOLDS, [
        (SENDER_CPP, replace_once("std::vector<std::int64_t> excluded = groups_.held(quota_, at);",
                                  "std::vector<std::int64_t> excluded;"))]),
    # 84 the list leaves out no connection whose circuit is open
    ("84-excluded-list-has-no-open-circuit", ("sender",), T_D_CIRCUIT, [
        (SENDER_CPP, replace_once("if (deps_.circuit->append_open(excluded, f.epoch, at).cleared)",
                                  "if (false && deps_.circuit->append_open(excluded, f.epoch, at).cleared)"))]),
    # 85 the attempt of a look is never destroyed: its quota unit and its breaker permit are never given back
    ("85-pass-leaks-the-attempt-of-every-look", ("sender",), T_D_RELEASE, [
        (SENDER_CPP, replace_once("        AttemptRun run{deps_,", "        AttemptRun& run = *new AttemptRun{deps_,"))]),

    # --- the look (outbound_sender.cpp) ---
    # 86 an overdue look goes through the send-time checks and is read
    ("86-overdue-look-is-read-like-any-other", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once("            if (look_->overdue) {", "            if (false && look_->overdue) {"))]),
    # 87 an overdue look ends with another reason
    ("87-overdue-look-ends-with-another-reason", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once('look_not_checked("timed_out");', 'look_not_checked("none");'))]),
    # 88 a look that ends unread counts one generation too many
    ("88-ended-look-counts-the-generation-it-did-not-read", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once("finish_look(DuplicateResult::NotChecked, why, look_->generation - 1, look_->rows);",
                                  "finish_look(DuplicateResult::NotChecked, why, look_->generation, look_->rows);"))]),
    # 89 a look that ends unread forgets the rows it saw
    ("89-ended-look-forgets-its-rows", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once("why, look_->generation - 1, look_->rows);", "why, look_->generation - 1, 0);"))]),
    # 90 a look goes through the send intent: it would write to the request
    ("90-look-records-a-send-intent", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("        if (looking())\n            return before_look_send();\n", ""))]),
    # 91 a look that ends marks the request's audit flag
    ("91-look-marks-the-audit-written", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("        count_duplicate(name);\n        if (result == DuplicateResult::Duplicate)",
                                  "        count_duplicate(name);\n"
                                  "        (void)deps_.backend.mark_audit_written(rec_.id, rec_.attempt_no, std::string{why});\n"
                                  "        if (result == DuplicateResult::Duplicate)"))]),
    # 92 the look is read with the key of the request's last generation
    ("92-look-reads-the-last-generation-only", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("looking() ? look_->generation : rec_.generation", "rec_.generation"))]),
    # 93 a look renders the mutation, not the read
    ("93-look-renders-the-mutation", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("        if (rec_.claim_is_probe || looking()) {\n"
                                  "            // A check and a look render the",
                                  "        if (rec_.claim_is_probe) {\n"
                                  "            // A check and a look render the"))]),
    # 94 a look is refused for the check deadline it does not have
    ("94-look-needs-a-check-deadline", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once("if (rec_.claim_is_probe && !rec_.probe_deadline_ms)",
                                  "if (!rec_.probe_deadline_ms)"))]),
    # 95 a hold of the send-time checks ends the look, and a denial only holds it
    ("95-hold-and-denial-are-swapped", ("sender",), T_D_CHECKS, [
        (SENDER_CPP, replace_once("            if (send_refusal_is_hold(r))\n                look_defer(kDuplicateLookRetry);",
                                  "            if (!send_refusal_is_hold(r))\n                look_defer(kDuplicateLookRetry);"))]),
    # 96 a denial ends the look with no name
    ("96-denial-ends-the-look-with-no-name", ("sender",), T_D_CHECKS, [
        (SENDER_CPP, replace_once("                look_not_checked(reason_text);", '                look_not_checked("refused");'))]),
    # 97 a denial adds to the refusal metric of requests
    ("97-denial-counts-as-a-refusal-of-a-request", ("sender",), T_D_CHECKS, [
        (SENDER_CPP, replace_once("            // denial ends the look.\n", "            // denial ends the look.\n            count_refusal(r);\n"))]),
    # 98 a look of a connection that is gone leaves its access token in the cache
    ("98-look-does-not-forget-a-removed-connection", ("sender",), T_D_GONE, [
        (SENDER_CPP, replace_once("            if (r == SendRefusal::ConnectionRemoved)\n"
                                  "                tokens_.forget(rec_.connection_id);\n"
                                  "            if (send_refusal_is_hold(r))",
                                  "            if (send_refusal_is_hold(r))"))]),
    # 99 a pacer hold counts as a paced release of a request
    ("99-paced-look-counts-as-a-paced-request", ("sender",), T_D_HOLDS, [
        (SENDER_CPP, in_region("void release_paced(std::chrono::milliseconds wait) {", FN_END,
                               "        if (looking()) {\n            look_defer(look_wait(wait));\n"
                               "            return;\n        }\n", ""))]),
    # 100 a quota hold counts as a deferred request
    ("100-quota-held-look-counts-as-a-deferred-request", ("sender",), T_D_QUOTA_HELD, [
        (SENDER_CPP, in_region("void release_quota(std::chrono::milliseconds wait, QuotaWhy why) {", FN_END,
                               "        if (looking()) {\n            look_defer(look_wait(wait));\n"
                               "            return;\n        }\n", ""))]),
    # 101 an open circuit gives a look back like a claim
    ("101-circuit-held-look-is-released-like-a-claim", ("sender",), T_D_CIRCUIT, [
        (SENDER_CPP, in_region("void release_circuit(std::chrono::milliseconds wait) {", FN_END,
                               "        if (looking()) {\n            look_defer(look_wait(wait));\n"
                               "            return;\n        }\n", ""))]),
    # 102 a held look waits less than a second, or for a rounded-down wait
    ("102-held-look-waits-a-rounded-down-wait", ("sender",), T_D_PACED, [
        (SENDER_CPP, replace_once("return std::max(std::chrono::seconds{1}, std::chrono::ceil<std::chrono::seconds>(wait));",
                                  "return std::chrono::duration_cast<std::chrono::seconds>(wait);"))]),
    # --- the look: before the read ---
    # 103 the attempt row is written with no leadership to look under
    ("103-look-writes-its-attempt-row-without-the-fence", ("sender",), T_D_BEFORE_ROW, [
        (SENDER_CPP, replace_once("        if (!deps_.fence || !fence()) {\n"
                                  "            spdlog::warn(\"outbound_sender: request {}: leadership lost before a duplicate look\",",
                                  "        if (false) {\n"
                                  "            spdlog::warn(\"outbound_sender: request {}: leadership lost before a duplicate look\","))]),
    # 104 a look that has no time left before its attempt row writes the row
    ("104-look-checks-its-time-only-after-the-attempt-row", ("sender",), T_D_BEFORE_ROW, [
        (SENDER_CPP, in_region("BeforeSend before_look_send() {", FN_END, "if (!claim_has_room()) {", "if (false) {"))]),
    # 105 the failed attempt row does not stop the look
    ("105-look-reads-without-its-attempt-row", ("sender",), T_D_AUDIT, [
        (SENDER_CPP, replace_once('        if (!audit(kDuplicateAction, "attempted",\n'
                                  '                   look_detail("none", look_->generation - 1, look_->rows, "none"))) {',
                                  '        if ((static_cast<void>(audit(kDuplicateAction, "attempted",\n'
                                  '                   look_detail("none", look_->generation - 1, look_->rows, "none"))), false)) {'))]),
    # 106 the failed attempt row does not end the pass
    ("106-failed-attempt-row-does-not-end-the-pass", ("sender",), T_D_AUDIT, [
        (SENDER_CPP, replace_once("            look_defer(kDuplicateLookRetry);\n            look_exit_ = LookExit::Halt;\n"
                                  "            return BeforeSend::Stop;",
                                  "            look_defer(kDuplicateLookRetry);\n            return BeforeSend::Stop;"))]),
    # 107 the attempt row counts a generation too many
    ("107-attempt-row-counts-the-generation-it-is-about-to-read", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once('look_detail("none", look_->generation - 1, look_->rows, "none")',
                                  'look_detail("none", look_->generation, look_->rows, "none")'))]),
    # 108 the last look at the leadership is dropped
    ("108-look-is-read-without-the-last-check-of-leadership", ("sender",), T_D_RELEASE, [
        (SENDER_CPP, replace_once("        const bool leading = deps_.leader_ok && deps_.leader_ok();\n"
                                  "        const bool stopping = deps_.stop_requested && deps_.stop_requested();\n"
                                  "        if (!leading || stopping) {\n            spdlog::warn(\"outbound_sender: request {}: a duplicate look is not read",
                                  "        const bool leading = true;\n"
                                  "        const bool stopping = deps_.stop_requested && deps_.stop_requested();\n"
                                  "        if (!leading || stopping) {\n            spdlog::warn(\"outbound_sender: request {}: a duplicate look is not read"))]),
    # 109 the last look at a stop is dropped
    ("109-look-is-read-after-a-stop", ("sender",), T_D_BEFORE_ROW, [
        (SENDER_CPP, replace_once("        const bool stopping = deps_.stop_requested && deps_.stop_requested();\n"
                                  "        if (!leading || stopping) {",
                                  "        const bool stopping = false;\n"
                                  "        if (!leading || stopping) {"))]),
    # 110 the time left is not checked at the read
    ("110-look-is-read-with-no-time-left", ("sender",), T_D_RELEASE, [
        (SENDER_CPP, in_region("void send_look() {", FN_END, "if (!claim_has_room()) {", "if (false) {"))]),
    # --- the look: the read ---
    # 111 the quota unit is not marked as spent
    ("111-look-does-not-mark-its-quota-unit-spent", ("sender",), T_D_SPENT, [
        (SENDER_CPP, replace_once("        // From here the quota unit counts as spent, as for a check.\n"
                                  "        if (ticket_)\n            quota_.mark_sent(*ticket_);\n",
                                  "        // From here the quota unit counts as spent, as for a check.\n"))]),
    # 112 a look that was read is not told so: the pass does not end
    ("112-look-that-was-read-reports-its-last-step", ("sender",), T_D_INTERVAL, [
        (SENDER_CPP, replace_once("return look_sent_ ? LookExit::Read : look_exit_;", "return look_exit_;"))]),
    # 113 the read is not noted as sent: nothing counts it against the interval
    ("113-look-does-not-note-that-it-was-sent", ("sender",), T_D_THROW, [
        (SENDER_CPP, replace_once("        look_sent_ = true;\n", ""))]),
    # 114 a thrown read is not a failure of the breaker
    ("114-thrown-read-is-not-a-failure", ("sender",), T_D_THROW, [
        (SENDER_CPP, in_region("void send_look() {", FN_END, "            note_circuit(BreakerSignal::Failure);\n", ""))]),
    # 115 a thrown read is not counted as undecided
    ("115-thrown-read-is-not-counted", ("sender",), T_D_THROW, [
        (SENDER_CPP, in_region("void send_look() {", FN_END, '            count_duplicate("undecided");\n', ""))]),
    # 116 the end of the read is not noted for the pacer
    ("116-read-does-not-note-its-end-for-the-pacer", ("sender",), T_D_PACED, [
        (SENDER_CPP, replace_once("        pacer_.note_send_end(rec_.connection_id, now());\n"
                                  "        wipe_.wipe();\n"
                                  "        // The rows this generation holds",
                                  "        wipe_.wipe();\n        // The rows this generation holds"))]),
    # 117 the result of the read does not reach the breaker
    ("117-read-result-does-not-reach-the-breaker", ("sender",), T_D_CIRCUIT, [
        (SENDER_CPP, in_region("void send_look() {", FN_END, "note_circuit(breaker_signal(",
                               "static_cast<void>(breaker_signal("))]),
    # 118 the holds of the answer (a throttle, a refused credential) are not applied
    ("118-read-answer-sets-no-hold", ("sender",), T_D_HOLDS, [
        (SENDER_CPP, in_region("void send_look() {", FN_END, "apply_holds(settled, observed, result.core.outcome);",
                               "static_cast<void>(settled);"))]),
    # 119 the breaker is not told after the read
    ("119-read-does-not-report-the-breaker", ("sender",), T_D_STATUS, [
        (SENDER_CPP, replace_once("        finish_read(added, delay);\n        report_circuit();",
                                  "        finish_read(added, delay);"))]),
    # 120 a refused token is not fed back: the look does not wait for the new token
    ("120-look-does-not-wait-for-a-new-token", ("sender",), T_D_TOKEN, [
        (SENDER_CPP, replace_once("            if (rec_.claim_is_probe || looking())\n"
                                  "                mapped.spec.probe_delay = kTokenRefreshDelay;",
                                  "            if (rec_.claim_is_probe)\n"
                                  "                mapped.spec.probe_delay = kTokenRefreshDelay;"))]),
    # --- the look: what the read came to ---
    # 121 one row is read as none
    ("121-one-row-is-read-as-none", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once("                case ProbeFinding::One:\n                    added = 1;",
                                  "                case ProbeFinding::One:\n                    added = 0;"))]),
    # 122 many rows are read as one
    ("122-many-rows-are-read-as-one", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once("                case ProbeFinding::Many:\n                    added = 2;",
                                  "                case ProbeFinding::Many:\n                    added = 1;"))]),
    # 123 two rows seen in all do not make a duplicate
    ("123-two-rows-are-not-a-duplicate", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once("if (total >= 2) {", "if (total > 2) {"))]),
    # 124 the last generation is not the end of the look
    ("124-last-generation-does-not-end-the-look", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once("} else if (look_->generation >= rec_.generation) {",
                                  "} else if (look_->generation > rec_.generation) {"))]),
    # 125 the rows seen in the generations before are forgotten
    ("125-rows-of-the-earlier-generations-are-not-added", ("sender",), T_D_ADD + "; " + T_D_CARRY, [
        (SENDER_CPP, replace_once("const std::int32_t total = look_->rows + *added;",
                                  "const std::int32_t total = *added;"))]),
    # 126 an advance carries the rows of its own generation only
    ("126-advance-carries-only-the-rows-of-its-generation", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once("            step.rows = total;", "            step.rows = *added;"))]),
    # 127 an answer that decided nothing is not counted
    ("127-undecided-answer-is-not-counted", ("sender",), T_D_UNDECIDED, [
        (SENDER_CPP, in_region("void finish_read(", FN_END, '            count_duplicate("undecided");\n', ""))]),
    # 128 an answer that decided nothing waits the standard time, whatever the answer asked for
    ("128-undecided-answer-ignores-the-wait-it-asked-for", ("sender",), T_D_HOLDS, [
        (SENDER_CPP, in_region("void finish_read(", FN_END, "look_defer(delay);", "look_defer(kDuplicateLookRetry);"))]),
    # 129 a look that found nothing is audited as recorded, like a finding
    ("129-clear-look-is-audited-as-recorded", ("sender",), T_D_ADD, [
        (SENDER_CPP, replace_once('result == DuplicateResult::Clear ? "success" : "recorded",\n'
                                  '                   look_detail(name',
                                  '"recorded",\n                   look_detail(name'))]),
    # 130 a look that ended with no answer is audited as a success
    ("130-unread-look-is-audited-as-a-success", ("sender",), T_D_OVERDUE, [
        (SENDER_CPP, replace_once('result == DuplicateResult::Clear ? "success" : "recorded",\n'
                                  '                   look_detail(name',
                                  'result == DuplicateResult::Duplicate ? "recorded" : "success",\n'
                                  '                   look_detail(name'))]),
    # --- the look: the outcome row and the step ---
    # 131 the outcome row's failure does not stop the step
    ("131-failed-outcome-row-does-not-stop-the-step", ("sender",), T_D_AUDIT, [
        (SENDER_CPP, replace_once(FINISH_AUDIT_HEAD,
                                  "        if ((static_cast<void>(" + FINISH_AUDIT_CALL + "), false)) {"))]),
    # 132 the outcome row is written after the step
    ("132-outcome-row-is-written-after-the-step", ("sender",), T_D_READS, [
        (SENDER_CPP, replace_once(FINISH_AUDIT_HEAD, "        if (false && !" + FINISH_AUDIT_CALL + ") {")),
        (SENDER_CPP, replace_once("        count_duplicate(name);\n        if (result == DuplicateResult::Duplicate)",
                                  "        count_duplicate(name);\n        static_cast<void>(" + FINISH_AUDIT_CALL + ");\n"
                                  "        if (result == DuplicateResult::Duplicate)"))]),
    # 133 the outcome row is written whoever leads
    ("133-outcome-row-is-written-without-the-fence", ("sender",), T_D_STEP, [
        (SENDER_CPP, replace_once("        if (!fence()) {\n"
                                  "            spdlog::warn(\"outbound_sender: request {}: no leadership to end a duplicate look\",",
                                  "        if (false && !fence()) {\n"
                                  "            spdlog::warn(\"outbound_sender: request {}: no leadership to end a duplicate look\","))]),
    # 134 a step that did not take effect is read as one that did
    ("134-refused-step-is-read-as-stored", ("sender",), T_D_STEP, [
        (SENDER_CPP, replace_once("        if (!*stored) {\n"
                                  "            spdlog::info(\"outbound_sender: request {}: a duplicate look step no longer applies\",",
                                  "        if (false && !*stored) {\n"
                                  "            spdlog::info(\"outbound_sender: request {}: a duplicate look step no longer applies\","))]),
    # 135 a result is counted although its step did not take effect
    ("135-result-is-counted-before-its-step", ("sender",), T_D_STEP, [
        (SENDER_CPP, replace_once("        if (!store_look_step(step))\n            return;\n        count_duplicate(name);",
                                  "        const bool took = store_look_step(step);\n        count_duplicate(name);\n"
                                  "        if (!took)\n            return;"))]),
    # 136 a step that does not apply holds the look in the pass, instead of ending the pass
    ("136-refused-step-does-not-end-the-pass", ("sender",), T_D_NO_EFFECT, [
        (SENDER_CPP, replace_once('"outbound_sender: request {}: a duplicate look step no longer applies",\n'
                                  "                         rec_.id);\n            look_exit_ = LookExit::Halt;",
                                  '"outbound_sender: request {}: a duplicate look step no longer applies",\n'
                                  "                         rec_.id);\n            look_exit_ = LookExit::Moved;"))]),
    # 137 a failed store call holds the look in the pass, instead of ending the pass
    ("137-failed-step-does-not-end-the-pass", ("sender",), T_D_NO_EFFECT, [
        (SENDER_CPP, replace_once("                         rec_.id, request_error_name(stored.error()));\n"
                                  "            look_exit_ = LookExit::Halt;",
                                  "                         rec_.id, request_error_name(stored.error()));\n"
                                  "            look_exit_ = LookExit::Moved;"))]),
    # 138 an error line for a result that is not a duplicate
    ("138-error-line-for-every-result", ("sender",), T_D_ERROR_LINE, [
        (SENDER_CPP, replace_once("        if (result == DuplicateResult::Duplicate)\n"
                                  "            spdlog::error(\"outbound_sender: request {} on connection {}: the duplicate look found \"",
                                  "        if (true)\n"
                                  "            spdlog::error(\"outbound_sender: request {} on connection {}: the duplicate look found \""))]),
    # 139 an exception does not hold the look
    ("139-exception-does-not-hold-the-look", ("sender",), T_D_CHECKS, [
        (SENDER_CPP, replace_once("            wipe_.wipe();\n            look_defer(kDuplicateLookRetry);\n"
                                  "        } catch (...) { // the look stays due and is found again",
                                  "            wipe_.wipe();\n"
                                  "        } catch (...) { // the look stays due and is found again"))]),

    # --- the metric (outbound_sender.cpp) ---
    # 140 the undecided series is not seeded
    ("140-undecided-series-is-not-seeded", ("sender",), T_D_METRICS, [
        (SENDER_CPP, replace_once('constexpr std::string_view kDuplicateResults[] = {"clear", "duplicate", "undecided", "not_checked"};',
                                  'constexpr std::string_view kDuplicateResults[] = {"clear", "duplicate", "not_checked"};'))]),
    # 141 the series is described as a gauge
    ("141-series-is-described-as-a-gauge", ("sender",), T_D_METRICS, [
        (SENDER_CPP, replace_once('"vendor read that decided nothing, tried again later)",\n                "counter");',
                                  '"vendor read that decided nothing, tried again later)",\n                "gauge");'))]),

    # --- the wait of a look (outbound_sender.cpp) ---
    # 142 a wait longer than the whole limit is asked for as it is, and the store refuses the step
    ("142-long-wait-is-not-cut-to-the-limit", ("sender",), T_D_LONG_WAIT, [
        (SENDER_CPP, replace_once("        step.delay = std::min(delay, kDuplicateLookLimit);",
                                  "        step.delay = delay;"))]),

    # --- our client certificate on a look (outbound_sender.cpp) ---
    # 143 the look's request carries no identity
    ("143-look-request-has-no-identity", ("sender",), T_D_CLIENT, [
        (SENDER_CPP, replace_once("            prepared_->request.client_identity = std::move(*identity);\n",
                                  "            if (!looking())\n"
                                  "                prepared_->request.client_identity = std::move(*identity);\n"))]),
    # 144 a key that cannot be read ends the look instead of deferring it
    ("144-look-key-fault-ends-the-look", ("sender",), T_D_CLIENT, [
        (SENDER_CPP, replace_once("            if (!identity)\n                return refuse(identity.error() == ClientIdentityFault::CertificateExpired\n",
                                  "            if (!identity && looking()) {\n"
                                  "                look_not_checked(send_refusal_name(SendRefusal::ClientKeyUnavailable));\n"
                                  "                return BeforeSend::Stop;\n            }\n"
                                  "            if (!identity)\n                return refuse(identity.error() == ClientIdentityFault::CertificateExpired\n"))]),
]
assert len({m[0] for m in MUTANTS}) == len(MUTANTS)


def filter_of(suites):
    return ",".join(SUITES[s][1] for s in suites)


def hashes():
    files = sorted((REPO / SRC).glob("outbound_*")) + [REPO / t for t in TESTS]
    files += sorted((REPO / "tests/unit/server").glob("outbound_*.hpp"))
    files += [Path(__file__).resolve()]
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


def build_tree(build, args, work, name, plan, cache):
    """Compile and link the copy of the sources with the plan's patches; returns the executable.
    `cache` holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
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
    return exe


def run_exe(exe, case_filter, name):
    """(case count, failed count, skipped count) of one run of `exe` on `case_filter`."""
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
    """Resolve every patch against the real files, with no build. True when every mutant's anchors
    are found exactly once and every mutant changes its files."""
    ok = True
    for name, suites, expected, patches in selected:
        try:
            plan = resolve(name, patches)
            for rel, fns in plan.items():
                before = (REPO / SRC / rel).read_text(encoding="utf-8")
                after = before
                for fn in fns:
                    after = fn(after)
                if after == before:
                    raise ValueError(f"{name}: the patch of {rel} changed nothing")
            print(f"{name}: anchors ok ({', '.join(sorted(plan))}); suites: {', '.join(suites)}; "
                  f"killed by: {expected}")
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
    ap.add_argument("--list", action="store_true",
                    help="print each mutant with its suites and test case; no build")
    args = ap.parse_args()
    selected = [m for m in MUTANTS if args.only in m[0]]
    if args.list:
        for name, suites, expected, patches in selected:
            print(f"{name}: suites {', '.join(suites)}; killed by: {expected}")
        return 0
    if args.check_anchors:
        return 0 if check_anchors(selected) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors or --list)")
    if not selected:
        print("no mutant matches --only")
        return 2
    wanted = (list(SUITES) if args.baseline_only
              else [s for s in SUITES if any(s in m[1] for m in selected)])
    if "store" in wanted and not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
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

    build = Build(args.build)
    ok = True
    with tempfile.TemporaryDirectory(prefix="yuzu_test_mut_") as td:
        work, cache, base = Path(td), {}, {}
        base_exe = build_tree(build, args, work, "baseline", {}, cache)
        for suite in wanted:
            flt = SUITES[suite][1]
            base[flt] = run_exe(base_exe, flt, "baseline")
            cases, failed, skipped = base[flt]
            note(f"baseline {suite} {flt}: {cases} cases, {failed} failed, {skipped} skipped")
            if failed or skipped or not cases:
                ok = False
        if ok and args.baseline_only:
            note("BASELINE ONLY: no mutant was run")
        elif ok:
            for name, suites, expected, patches in selected:
                try:
                    plan = resolve(name, patches)
                    flt = filter_of(suites)
                    if flt not in base:
                        base[flt] = run_exe(base_exe, flt, "baseline")
                    exe = build_tree(build, args, work, name, plan, cache)
                    n, f, _ = run_exe(exe, flt, name)
                    verdict = (f"KILLED (run, {f} cases failed; expected: {expected})"
                               if n == base[flt][0] and f
                               else f"SURVIVED ({n} cases of {base[flt][0]}, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
    if hashes() != before:
        note("ERROR: a real source file changed during the run")
        ok = False
    scope = ("BASELINE ONLY" if args.baseline_only
             else "PARTIAL RUN" if args.only else "ALL MUTANTS KILLED")
    note(scope if ok else "FAILED")
    if args.report:
        Path(args.report).write_text("\n".join(lines) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
