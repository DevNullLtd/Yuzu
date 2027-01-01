#!/usr/bin/env python3
"""Mutation suite for the sender's check of an unclear class C send (probe-and-reconcile): the
request store's check arm of the claim, the settle steps, the release and reclaim of a check claim,
the overdue sweep and the send_again guards; the sender's exits, definition choice, wire key,
result table, backoff, housekeeping, metrics and audit rows; the check's result classifier; the
audit row helpers; and the resolution service's refusals.

Each mutant is one patch (or a few, in one file) applied to a COPY of the server sources in a fresh
temporary directory. The sources under test (the request store, the sender, the audit reconciler and
the resolution service) and the five test files that judge them are compiled with the compile
commands of an existing build directory, the runner's own main, and linked against that build's
libraries; only those objects come from the copy. A mutant patched in a header recompiles every
object of the copy. The real files are only ever read: their SHA-256 is checked before and after.

Each mutant names the test files that can kill it (the suites below), and the binary runs only the
cases of those files that carry the tag `outbound_probe` (the case filter of the suite). The
baseline is run with the same filter, so a mutant's case count is compared with the baseline's count
for the SAME filter.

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

usage: outbound_probe_sender_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                         [--baseline-only] [--check-anchors] [--list]
--build is a configured and built meson directory whose source tree is at the commit under test
(configured with the test files below, so that compile_commands.json names them).
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count for each suite,
                    and stop (no mutant). Run it as soon as the suite is written or changed,
                    before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 -I \\
                        tests/unit/server/mutants/outbound_probe_sender_mutants.py \\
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

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request_store", "outbound_sender",
                                           "outbound_audit_reconciler",
                                           "outbound_resolution_service"))

# suite name -> (test file, case filter). Every filter selects the cases of one file only: no other
# file of the binary carries these tag pairs.
SUITES = {
    "store": ("test_outbound_request_store_probe", "[outbound_request][outbound_probe]"),
    "sender": ("test_outbound_sender", "[outbound_sender][outbound_probe]"),
    "prepare": ("test_outbound_prepare", "[outbound_prepare][outbound_probe]"),
    "reconciler": ("test_outbound_audit_reconciler", "[outbound_reconciler][outbound_probe]"),
    "resolution": ("test_outbound_resolution_service", "[outbound_resolution][outbound_probe]"),
}
TESTS = ("tests/unit/test_runner_main.cpp",
         "tests/unit/server/fake_vendor/fake_vendor.cpp") + tuple(
    f"tests/unit/server/{SUITES[k][0]}.cpp"
    for k in ("store", "sender", "prepare", "reconciler", "resolution"))

STORE_CPP = "outbound_request_store.cpp"
SENDER_CPP = "outbound_sender.cpp"
PREPARE_HPP = "outbound_prepare.hpp"
RECONCILER_CPP = "outbound_audit_reconciler.cpp"
RECONCILER_HPP = "outbound_audit_reconciler.hpp"
RESOLUTION_CPP = "outbound_resolution_service.cpp"

# The test cases the mutants are expected to be killed by.
T_ARM_GUARDS = ("request store[pg]: a check that is not due, owes a row or is past its deadline "
                "is not claimed")
T_CLAIM = "request store[pg]: a due check is claimed like a send and marked as a check"
T_ORDER = "request store[pg]: sends and checks share one due-time order"
T_OPEN = ("request store[pg]: an unclear send settled Open waits for its check with a fixed "
          "deadline")
T_AGAIN = "request store[pg]: a check settled Again waits again and keeps its deadline"
T_END = "request store[pg]: a check settled End closes the check: delivered, none or many"
T_KIND = "request store[pg]: a settle of the other kind of claim changes nothing"
T_RELEASE_KIND = ("request store[pg]: a check is never given back to retry_wait or dead, and a "
                  "send is never given back to needs_resolution")
T_RECLAIM_AFTER = ("request store[pg]: a check claim lost after its intent owes an outcome row "
                   "and keeps its check")
T_RECLAIM_SEND = ("request store[pg]: a send lost after its intent opens its check when a delay "
                  "was stored, and waits for an operator when not")
T_OVERDUE = "request store[pg]: an overdue check ends, whatever the request owes"
T_OVERDUE_OWED = ("request store[pg]: an overdue check that owes a row keeps the reason of the "
                  "unclear send, and the reasons of the check itself end as probe_timed_out")
T_SEND_AGAIN = ("request store[pg]: send again is refused while a check is open and for good "
                "after a duplicate, and allowed after none")

T_S_EXITS = ("sender: every exit before a check's send gives the claim back to needs_resolution, "
             "never to retry_wait or dead")
T_S_TABLE = ("sender: the table of a check's answers, row by row, and none ends in a state that "
             "sends the mutation again")
T_S_SENDS = ("sender: a check sends the read its mutation names, with the same wire key and no "
             "variables")
T_S_QUEUED = "sender: a check request queued directly is refused and never sent"
T_S_EXCEPTION = ("sender: an exception after a check's intent asks again and never sends the "
                 "mutation")
T_S_MAP = "map_probe_result: the table, with no row that ends in retry_wait, dead or pending"
T_S_BACKOFF = ("sender: a check's backoff counts the checks made, and a 401, a 429 and a "
               "Retry-After hold as for a send")
T_S_BUDGET = "sender: a budget kept per definition counts a check under its own definition"
T_S_SWEEP = ("sender: housekeeping ends overdue checks before any claim, whatever the "
             "connection's state, and a failure there does not stop the claims")
T_S_COUNT = ("sender: a check is counted by what it found, once, and only when its settle took "
             "effect")
T_S_NEUTRAL = ("sender: a check refused for a credential fault is read as one neutral reason")
T_S_ROWS = ("sender: a check's outcome row and the reconciler's row for the same columns agree")

T_P_CONSISTENT = ("T-PROBE classify_probe_result: only a consistent Definite result reaches "
                  "evaluate_probe")

T_R_ROW = ("reconciler: the row of a check carries probe=true and, when the reason records one, "
           "the finding")
T_R_HELPERS = "probe audit helpers: the finding and the suffix come from the reason alone"

T_X_BOTH = ("resolution service: send_again of a request whose check found more than one row is "
            "duplicate_found, for good")
T_X_PREVIEW = ("resolution service: a preview of a request whose check is open or found more "
               "than one row is refused")
T_X_NOTHING_WRITTEN = ("resolution service: send_again of a request whose check is open is "
                       "check_open, before anything is written")
T_X_OTHER_ACTIONS = ("resolution service: delivered and abandon are allowed while a check is "
                     "open and after it found more than one row")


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
OVERDUE_FN = "OutboundRequestStore::end_overdue_probes(std::size_t limit, const LeaderFence& fence) {"

# The check arm of the claim, as it is written twice: in the pick and in the outer WHERE.
ARM_PICK_GUARDS = ("\"r.state = 'needs_resolution' AND NOT r.audit_owed AND r.probe_next_at <= "
                   "now() AND \"")
ARM_OUTER_GUARDS = ("\"OR (state = 'needs_resolution' AND NOT audit_owed AND probe_next_at <= "
                    "now() AND \"")

# name, suites that can kill it, test case expected to kill it, [(file under server/core/src, patch)]
MUTANTS = [
    # --- request store: the claim (outbound_request_store.cpp) ---
    # 1 a check that still owes its outcome row is claimed (the pick and the outer WHERE both)
    ("01-claim-check-arm-takes-a-request-that-owes-a-row", ("store",), T_ARM_GUARDS, [
        (STORE_CPP, replace_once(
            ARM_PICK_GUARDS,
            "\"r.state = 'needs_resolution' AND r.probe_next_at <= now() AND \"")),
        (STORE_CPP, replace_once(
            ARM_OUTER_GUARDS,
            "\"OR (state = 'needs_resolution' AND probe_next_at <= now() AND \""))]),
    # 2 a check is claimed before its next check time
    ("02-claim-check-arm-ignores-the-next-check-time", ("store",), T_ARM_GUARDS + "; " + T_CLAIM, [
        (STORE_CPP, replace_once(
            ARM_PICK_GUARDS, "\"r.state = 'needs_resolution' AND NOT r.audit_owed AND \"")),
        (STORE_CPP, replace_once(
            ARM_OUTER_GUARDS, "\"OR (state = 'needs_resolution' AND NOT audit_owed AND \""))]),
    # 3 a check is claimed after its deadline
    ("03-claim-check-arm-ignores-the-deadline", ("store",), T_ARM_GUARDS, [
        (STORE_CPP, replace_once("\"now() < r.probe_deadline\";", "\"true\";")),
        (STORE_CPP, replace_once("\"now() < probe_deadline)) AND \" +", "\"true)) AND \" +"))]),
    # 4 the outer WHERE does not know the check arm: a picked check is never claimed
    ("04-claim-outer-where-drops-the-check-arm", ("store",), T_CLAIM, [
        (STORE_CPP, replace_once(
            "\"OR (state = 'needs_resolution' AND NOT audit_owed AND probe_next_at <= now() AND \"\n"
            "            \"now() < probe_deadline)) AND \" +",
            "\"OR false) AND \" +"))]),
    # 5 a due send is always picked before a due check: the checks starve behind the sends
    ("05-claim-order-puts-every-send-before-the-checks", ("store",), T_ORDER, [
        (STORE_CPP, replace_once(
            "\"))) ORDER BY CASE WHEN r.state = 'needs_resolution' THEN r.probe_next_at ELSE \"",
            "\"))) ORDER BY (r.state = 'needs_resolution'), CASE WHEN r.state = "
            "'needs_resolution' THEN r.probe_next_at ELSE \""))]),

    # --- request store: settle (outbound_request_store.cpp) ---
    # 6 a settle matches a claim of either kind
    ("06-settle-matches-either-kind-of-claim", ("store",), T_KIND, [
        (STORE_CPP, replace_once("\"claim_is_probe = $12::boolean AND \" +",
                                 "\"$12::boolean IS NOT NULL AND \" +"))]),
    # 7 Open puts the deadline at the settle delay, without the limit after it
    ("07-settle-open-deadline-without-the-limit", ("store",), T_OPEN, [
        (STORE_CPP, replace_once("std::to_string(delay_s + kProbeLimit.count()),",
                                 "std::to_string(delay_s),"))]),
    # 8 Again moves the deadline, so a check that never decides is never ended
    ("08-settle-again-moves-the-deadline", ("store",), T_AGAIN, [
        (STORE_CPP, replace_once(
            "\"$10::double precision) WHEN 'end' THEN NULL ELSE probe_deadline END, \"",
            "\"$10::double precision) WHEN 'again' THEN now() + make_interval(secs => "
            "$9::double precision) WHEN 'end' THEN NULL ELSE probe_deadline END, \""))]),
    # 9 End leaves both times set: the check stays open (and a delivered row carries one)
    ("09-settle-end-leaves-the-check-open", ("store",), T_END, [
        (STORE_CPP, replace_once(
            "\"$9::double precision), probe_deadline) WHEN 'end' THEN NULL ELSE probe_next_at "
            "END, \"",
            "\"$9::double precision), probe_deadline) ELSE probe_next_at END, \"")),
        (STORE_CPP, replace_once(
            "\"$10::double precision) WHEN 'end' THEN NULL ELSE probe_deadline END, \"",
            "\"$10::double precision) ELSE probe_deadline END, \""))]),

    # --- request store: release (outbound_request_store.cpp) ---
    # 10 a release matches a claim of either kind: a check can go to retry_wait or dead
    ("10-release-matches-either-kind-of-claim", ("store",), T_RELEASE_KIND, [
        (STORE_CPP, replace_once("\"r.claim_is_probe = ($3 = 'needs_resolution') AND NOT \" +",
                                 "\"NOT \" +"))]),

    # --- request store: reclaim (outbound_request_store.cpp) ---
    # 11 a check claim lost after its intent keeps its reason (its outcome row would then describe
    # the unclear send, not the lost check)
    ("11-reclaim-check-lost-after-its-intent-keeps-the-old-reason", ("store",), T_RECLAIM_AFTER, [
        (STORE_CPP, replace_once(
            "\" THEN 'probe_lost' ELSE r.outcome_reason END) WHEN \"",
            "\" THEN r.outcome_reason ELSE r.outcome_reason END) WHEN \""))]),
    # 12 a send lost after its intent never opens its check, although a delay was stored
    ("12-reclaim-send-with-a-stored-delay-opens-no-check", ("store",), T_RECLAIM_SEND, [
        (STORE_CPP, replace_once("\" AND r.probe_delay_s IS NOT NULL)\";", "\" AND false)\";"))]),

    # --- request store: the overdue sweep (outbound_request_store.cpp) ---
    # 13 the sweep gives a row that owes its outcome row a reason of its own
    ("13-overdue-sweep-gives-a-row-that-owes-one-a-reason-of-its-own", ("store",),
     T_OVERDUE + "; " + T_OVERDUE_OWED, [
        (STORE_CPP, replace_once(
            "\"NULL, outcome_reason = CASE WHEN audit_owed AND outcome_reason IS NOT NULL AND \"",
            "\"NULL, outcome_reason = CASE WHEN false AND \""))]),
    # 14 the sweep ends a check before its deadline (the pick and the outer statement both)
    ("14-overdue-sweep-ends-checks-before-their-deadline", ("store",), T_OVERDUE, [
        (STORE_CPP, in_region(OVERDUE_FN, FN_END, "\"<= now() AND \" +", "\"IS NOT NULL AND \" +")),
        (STORE_CPP, in_region(OVERDUE_FN, FN_END,
                              "\"'needs_resolution' AND probe_deadline <= now() AND \" +",
                              "\"'needs_resolution' AND probe_deadline IS NOT NULL AND \" +"))]),

    # --- request store: send_again (outbound_request_store.cpp) ---
    # 15 send_again takes a request whose check is open
    ("15-send-again-takes-a-request-whose-check-is-open", ("store",), T_SEND_AGAIN, [
        (STORE_CPP, replace_once(
            "\"state = 'needs_resolution' AND attempt_no = $2::integer AND probe_deadline IS "
            "NULL AND \"",
            "\"state = 'needs_resolution' AND attempt_no = $2::integer AND \""))]),
    # 16 send_again takes a request whose check found more than one row
    ("16-send-again-takes-a-request-with-a-duplicate-found", ("store",), T_SEND_AGAIN, [
        (STORE_CPP, replace_once("\"NOT duplicate_found RETURNING state, generation\",",
                                 "\"true RETURNING state, generation\","))]),

    # --- sender (outbound_sender.cpp) ---
    # 17 a held check goes back to retry_wait
    ("17-sender-hold-gives-a-check-back-to-retry-wait", ("sender",), T_S_EXITS, [
        (SENDER_CPP, replace_once(
            "spec.to = rec_.claim_is_probe ? RequestState::NeedsResolution : "
            "RequestState::RetryWait;",
            "spec.to = RequestState::RetryWait;"))]),
    # 18 a denied check ends dead, like a send
    ("18-sender-denial-ends-a-check-dead", ("sender",), T_S_EXITS, [
        (SENDER_CPP, replace_once(
            "        } else if (rec_.claim_is_probe) {\n"
            "            spec.to = RequestState::NeedsResolution;",
            "        } else if (false) {\n"
            "            spec.to = RequestState::NeedsResolution;"))]),
    # 19 an exception after a check's intent is not settled as a check asking again
    ("19-sender-exception-after-a-check-does-not-ask-again", ("sender",), T_S_EXCEPTION, [
        (SENDER_CPP, replace_once(
            "        if (rec_.claim_is_probe) {\n"
            "            spec.reason = std::string{reason::kProbeRetry};",
            "        if (false) {\n"
            "            spec.reason = std::string{reason::kProbeRetry};"))]),
    # 20 a check renders the mutation, not the read its declaration names
    ("20-sender-check-renders-the-mutation", ("sender",), T_S_SENDS, [
        (SENDER_CPP, replace_once(
            "            check_ref = DefinitionRef{rec_.pack, read->id};\n"
            "            definition = read;\n",
            "            check_ref = DefinitionRef{rec_.pack, read->id};\n"))]),
    # 21 the wire key the check looks for is not kept: every answer reads as no finding
    ("21-sender-check-reads-with-no-wire-key", ("sender",), T_S_TABLE, [
        (SENDER_CPP, replace_once("        wire_key_ = *wire_key;\n", ""))]),
    # 22 a check request queued as a request of its own is sent
    ("22-sender-queued-check-request-is-sent", ("sender",), T_S_QUEUED, [
        (SENDER_CPP, replace_once(
            "} else if (definition->matches.has_value() || is_job_poll(*definition)) {",
            "} else if (is_job_poll(*definition)) {"))]),
    # 23 more than one row does not set duplicate_found
    ("23-sender-many-rows-do-not-set-duplicate-found", ("sender",), T_S_MAP, [
        (SENDER_CPP, replace_once(
            "            settle(ProbeStep::End, reason::kProbeFoundMany);\n"
            "            spec.duplicate_found = true;\n",
            "            settle(ProbeStep::End, reason::kProbeFoundMany);\n"))]),
    # 24 the backoff of a check starts again at its first step each time
    ("24-sender-check-backoff-ignores-the-checks-made", ("sender",), T_S_BACKOFF, [
        (SENDER_CPP, replace_once(
            "again(next_delay(in.checks_before + 1, in.retry_after, jitter).seconds);",
            "again(next_delay(1, in.retry_after, jitter).seconds);"))]),
    # 25 housekeeping does not end overdue checks
    ("25-sender-housekeeping-skips-the-overdue-sweep", ("sender",), T_S_SWEEP, [
        (SENDER_CPP, replace_once(
            "const auto overdue = deps_.backend.end_overdue_probes(kMaxClaimsPerTick, first);",
            "const std::expected<std::size_t, RequestError> overdue = std::size_t{0};"))]),
    # 26 a settle that did not take effect is counted as a finding
    ("26-sender-stale-settle-of-a-check-is-counted", ("sender",), T_S_COUNT, [
        (SENDER_CPP, replace_once("        if (settle_with(spec))\n            count_settled(spec);",
                                  "        settle_with(spec);\n        count_settled(spec);"))]),
    # 27 the sender's outcome row does not say it is a check
    ("27-sender-outcome-row-has-no-check-suffix", ("sender",), T_S_ROWS, [
        (SENDER_CPP, replace_once("probe_audit_suffix(spec.reason);", "std::string{};"))]),

    # --- classify_probe_result (outbound_prepare.hpp) ---
    # 28 a result that disagrees with itself reaches the evaluator
    ("28-probe-classifier-takes-an-inconsistent-result", ("prepare",), T_P_CONSISTENT, [
        (PREPARE_HPP, replace_once(
            "if (def.effect != Effect::Read || !detail::transport_consistent(core)) {",
            "if (def.effect != Effect::Read) {"))]),
    # 29 a result that is not a complete response reaches the evaluator
    ("29-probe-classifier-takes-a-result-that-is-not-definite", ("prepare",), T_P_CONSISTENT, [
        (PREPARE_HPP, replace_once(
            "    if (core.outcome != SendOutcome::Definite)\n"
            "        return out;\n"
            "    return evaluate_probe(",
            "    return evaluate_probe("))]),

    # --- audit rows of a check (outbound_audit_reconciler.{cpp,hpp}) ---
    # 30 the reconciler's row does not say it is a check
    ("30-reconciler-row-has-no-check-suffix", ("reconciler",), T_R_ROW, [
        (RECONCILER_CPP, replace_once('probe_audit_suffix(*r.outcome_reason) + " reconciled=true";',
                                      '" reconciled=true";'))]),
    # 31 a check that found its row without a readable reference is a clean success
    ("31-clean-success-ignores-a-check-reference-fault", ("reconciler",), T_R_HELPERS, [
        (RECONCILER_HPP, replace_once(
            "&&\n           why != reason::kProbeFoundReferenceUnknown;", ";"))]),

    # --- resolution service (outbound_resolution_service.cpp) ---
    # 32 a request that both found a duplicate and reads as open is answered check_open
    ("32-resolution-open-check-wins-over-a-duplicate", ("resolution",), T_X_BOTH, [
        (RESOLUTION_CPP, replace_once(
            "    if (duplicate_found)\n"
            "        return ResolutionError::DuplicateFound;\n"
            "    if (check_open)\n"
            "        return ResolutionError::CheckOpen;\n",
            "    if (check_open)\n"
            "        return ResolutionError::CheckOpen;\n"
            "    if (duplicate_found)\n"
            "        return ResolutionError::DuplicateFound;\n"))]),
    # 33 the preview of a request with an open check is made
    ("33-resolution-preview-of-a-request-with-an-open-check-is-made", ("resolution",),
     T_X_PREVIEW, [
        (RESOLUTION_CPP, replace_once("return refuse({*open_check, head->state, std::nullopt});",
                                      "static_cast<void>(open_check);"))]),
    # 34 send_again with an open check is refused only after the attempted row is written
    ("34-resolution-send-again-writes-before-it-refuses-an-open-check", ("resolution",),
     T_X_NOTHING_WRITTEN, [
        (RESOLUTION_CPP, replace_once('return fail(*open_check, head->state, "refused");',
                                      "static_cast<void>(open_check);"))]),
    # 35 delivered and abandon are refused while a check is open
    ("35-resolution-delivered-and-abandon-are-refused-while-a-check-is-open", ("resolution",),
     T_X_OTHER_ACTIONS, [
        (RESOLUTION_CPP, replace_once(
            "    if (plan.kind == Kind::SendAgain) {\n"
            "        if (const auto open_check = open_check_refusal(*head))",
            "    if (true) {\n"
            "        if (const auto open_check = open_check_refusal(*head))"))]),
    # 36 a throttled check waits as after its first check, however many were made
    ("36-sender-throttled-check-ignores-the-checks-made", ("sender",), T_S_MAP, [
        (SENDER_CPP, replace_once(
            "const Delay d = next_delay(in.checks_before + 1, in.retry_after, jitter);",
            "const Delay d = next_delay(1, in.retry_after, jitter);"))]),
    # 37 a check is counted under its mutation's budget
    ("37-sender-check-uses-the-mutation-budget", ("sender",), T_S_BUDGET, [
        (SENDER_CPP, replace_once("? std::string_view{definition->id}",
                                  "? std::string_view{rec_.definition_id}"))]),
]
MUTANTS += [
    # 38 a row that owes with the check's own reason (probe_retry, probe_lost) keeps it past the
    # deadline, so a request is held for an operator with a reason that says the check is open
    ("38-overdue-sweep-keeps-the-reasons-of-the-check-itself", ("store",), T_OVERDUE_OWED, [
        (STORE_CPP, replace_once(
            "            \"outcome_reason NOT IN ('\" +\n"
            "            std::string{reason::kProbeRetry} + \"', '\" + "
            "std::string{reason::kProbeLost} +\n"
            "            \"') THEN outcome_reason ELSE '\" + std::string{reason::kProbeTimedOut} +",
            "            \"true THEN outcome_reason ELSE '\" + std::string{reason::kProbeTimedOut} +"))]),
    # 39 a read shows the credential faults of a check as stored, which tells them apart
    ("39-read-shows-the-credential-faults-of-a-check-as-stored", ("sender",), T_S_NEUTRAL, [
        ("outbound_submit_common.hpp", replace_once("        return kNeutralProbeCredentialReason;",
                                                    "        return reason;"))]),
]
T_MARK = ("request store[pg]: the audit flag clears only for the reason its row was built from")
T_LATE = ("request store[pg]: a late finding of more than one row marks the request and changes "
          "nothing else")
T_HELD = ("request store[pg]: a check past its deadline counts as held, from its deadline, and "
          "every request is in exactly one of held and checking")
T_DUE = ("request store[pg]: the due age counts a check that is due and before its deadline, and "
         "a check past its deadline is held, not due")
T_REPLAY_DUPLICATE = ("request store[pg]: a replay is refused once a late finding of more than one "
                      "row marked a request that ended dead after send again, and a replay "
                      "without that finding goes on")
MUTANTS += [
    # 40 the flag clear ignores the reason: a sweep that changed it is not noticed
    ("40-mark-audit-written-ignores-the-reason", ("store",), T_MARK, [
        (STORE_CPP, replace_once(
            "outcome_reason IS NOT DISTINCT FROM ",
            "$3::text IS NOT NULL AND $3::text IS NOT DISTINCT FROM "))]),
    # 41 a late finding of more than one row is stored on the attempt only
    ("41-late-result-of-many-does-not-mark-the-request", ("store",), T_LATE, [
        (STORE_CPP, replace_once("SET duplicate_found = true WHERE id = ",
                                 "SET duplicate_found = duplicate_found WHERE id = "))]),
    # 42 the held count leaves out every check, as if its deadline had not passed
    ("42-held-count-leaves-out-a-check-past-its-deadline", ("store",), T_HELD, [
        (STORE_CPP, replace_once(
            "SELECT count(*) FILTER (WHERE probe_deadline IS NULL OR probe_deadline <= now()), ",
            "SELECT count(*) FILTER (WHERE probe_deadline IS NULL), "))]),
    # 43 the due age leaves out the checks that are due
    ("43-due-age-leaves-out-the-checks-that-are-due", ("store",), T_DUE, [
        (STORE_CPP, replace_once(
            "AND next_attempt_at <= now() AND expires_at > now()) OR (state = 'needs_resolution' ",
            "AND next_attempt_at <= now() AND expires_at > now()) OR (false AND state = "
            "'needs_resolution' "))]),
    # 44 replay_dead takes a dead request on which a check found more than one row: both the test of
    # the locked head and the guard of the UPDATE are dropped, so the mutant is not equivalent
    ("44-replay-takes-a-dead-request-with-a-duplicate-found", ("store",), T_REPLAY_DUPLICATE, [
        (STORE_CPP, replace_once("dropped || owed || duplicate)",
                                 "dropped || owed || (duplicate && false))")),
        (STORE_CPP, replace_once("\"AND NOT duplicate_found RETURNING state, generation\",",
                                 "\"RETURNING state, generation\","))]),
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
