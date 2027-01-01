#!/usr/bin/env python3
"""Mutation suite for the outbound circuit breaker (server/core/src/outbound_circuit_breaker.{hpp,cpp}).

Modelled on outbound_send_classify_mutants.py. Each mutant is a text patch applied to a COPY of the
breaker header or source in a fresh temporary directory (the other of the two is copied unpatched, in
the same relative layout). The copy is built standalone together with the REAL unit test file
(tests/unit/server/test_outbound_circuit_breaker.cpp, Catch2Main from the vcpkg tree) and run. The
patched directory comes first on the include path, so the test and the source both see the patched
header. The real files are only ever read: their SHA-256 is checked before and after the run, and
the script fails if one moved.

  * The unmodified copy (baseline) must pass every case, and must run at least one. Its test-case
    count is recorded; every mutant run must report the same count, or it is an ERROR. If the
    baseline fails, no mutant is run.
  * A mutant is KILLED when the build succeeds, the run ends normally with the baseline's case
    count, and at least one case fails. A timeout, a crash, unparsable output or a different case
    count is an ERROR, never a kill. A build failure is also an ERROR (the breaker files carry no
    static_assert of their own, so there is no compile-time kill).
  * A patch whose anchor text is not found exactly once is an ERROR (--dry-run checks all anchors
    without building).

Two kinds of mutant. The core mutants above patch the breaker files and are judged by building and
running the real unit test. The wiring mutants patch the sender's text (outbound_sender.cpp or .hpp,
read only, in memory): where the breaker is called, what is passed to it, the claim feed, the clear
on leadership loss, the attempt number handed to the backoff. They are judged by the breaker's
lexical gate (tests/test_outbound_circuit_breaker_lexical.py): killed when the gate that is clean on
the real tree reports a finding on the patched text. That is a text kill, not a behaviour kill: the
behavioural proof is test_outbound_sender.cpp, which this standalone harness does not build. The
headline says which is which.

Not a meson test: it builds one binary per mutant plus the baseline, so it is run by hand, one C++
build at a time, at nice 19:
  nice -n 19 python3 <this file> --vcpkg DIR --report FILE

usage: outbound_circuit_breaker_mutants.py [--vcpkg DIR] [--cxx CXX] [--only SUBSTR] [--keep]
                                           [--report FILE] [--dry-run] [--show]
  --vcpkg    vcpkg installed triplet dir (default: <repo>/vcpkg_installed/x64-linux); needs
             include/catch2, lib/libCatch2.a, lib/manual-link/libCatch2Main.a
  --only     run only the mutants (core or wiring) whose name contains SUBSTR. No match exits 2
             before building; a filtered run prints "PARTIAL RUN", never "ALL MUTANTS KILLED".
  --report   refused (exit 2) when it is one of the hashed inputs, this script, or under server/.
  --dry-run  apply every patch to the real text and check each anchor is found exactly once and
             changes the text; build nothing; also judges the wiring mutants (they need no build);
             exit 0 only when all anchors are fine and every wiring mutant is killed.
  --show     with --dry-run, print each patch as a unified diff.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import difflib
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
HPP_REL = Path("server/core/src/outbound_circuit_breaker.hpp")
CPP_REL = Path("server/core/src/outbound_circuit_breaker.cpp")
TEST_REL = Path("tests/unit/server/test_outbound_circuit_breaker.cpp")
GATE_REL = Path("tests/test_outbound_circuit_breaker_lexical.py")
SENDER_HPP_REL = Path("server/core/src/outbound_sender.hpp")
SENDER_CPP_REL = Path("server/core/src/outbound_sender.cpp")
TAG = "[outbound_breaker]"
TARGETS = {"hpp": HPP_REL, "cpp": CPP_REL}

# ---- shared anchors --------------------------------------------------------------------------
# breaker_signal (header)
SIG_5XX = ("    if (status >= 500 && status <= 599)\n"
           "            return BreakerSignal::Failure;\n")
SIG_THROTTLED = ("    if (throttled)\n"
                 "        return BreakerSignal::Neutral;\n")
SIG_4XX_COND = "if (status >= 200 && status <= 499 && status != 429)"
FAIL_GROUP_TAIL = ("    case R::ExceptionDuringSend:\n"
                   "    case R::SuccessDeadline:\n"
                   "        return BreakerSignal::Failure;\n")

# Closed-run handling of a permit issued while Closed (source)
CLOSED_GUARD = ("            if (found != entries_.end() && found->second.state != CircuitState::Closed)\n"
                "                return t;\n")
CLOSED_NEUTRAL_THEN_SUCCESS = ("            if (signal == BreakerSignal::Neutral)\n"
                               "                return t;\n"
                               "            if (signal == BreakerSignal::Success) {")
CLOSED_SUCCESS_BLOCK = ("            if (signal == BreakerSignal::Success) {\n"
                        "                if (found != entries_.end())\n"
                        "                    entries_.erase(found);\n"
                        "                return t;\n"
                        "            }\n")

# the trial
HALF_OPEN_HELD = "if (entry.trial_out && now < entry.lease_until) {"
TRIAL_ID_CHECK = ("if (entry.state != CircuitState::HalfOpen || !entry.trial_out || "
                  "entry.trial_id != trial)")
TRIAL_NEUTRAL = ("        if (signal == BreakerSignal::Neutral)\n"
                 "            return t; // stays HalfOpen; the next claim is the next trial\n")
TRIAL_SLOT_THEN_NEUTRAL = ("        entry.trial_out = false;\n"
                           "        entry.last_touch = now;\n" + TRIAL_NEUTRAL)

# the open time
D_CAP_BREAK = ("        if (d >= config.open_cap)\n"
               "            break;\n")
D_CAP_GUARD = ("        if (d > config.open_cap - d) // the double would pass the cap\n"
               "            return config.open_cap;\n")
D_FINAL_MIN = "    return std::min(d, config.open_cap);"
D_DOUBLINGS = "std::min(trips > 0 ? trips - 1 : std::size_t{0}, kMaxDoublings)"

# the table bound
ROOM_EARLY = ("    if (entries_.size() < kMaxTracked)\n"
              "        return true;\n")
ROOM_ERASE = ("    std::erase_if(entries_, [&](const auto& kv) { return now - kv.second.last_touch > "
              "idle; });\n")
ROOM_COUNTED = ("                if (!room_locked(now))\n"
                "                    return t; // not tracked: its failures are not counted\n")

# append_open
APPEND_COND = "if (entry.state == CircuitState::Open && now < entry.open_until)"
APPEND_NEWER = ("        if (epoch > epoch_) {\n"
                "            t.cleared = start_term_locked(epoch);\n"
                "            return t; // a new term starts empty: nothing from the old one is "
                "listed\n"
                "        }\n")
APPEND_OLDER = ("        if (epoch < epoch_)\n"
                "            return t; // a late worker of an older term: lists nothing\n")

# snapshot
SNAP_EPOCH = ("    if (epoch != epoch_) {\n"
              "        return rows;\n"
              "    }\n")

# name, property pinned, expect ("run"), target ("hpp" | "cpp"), [(old, new), ...]
MUTANTS = [
    # ---- what counts: breaker_signal
    ("01-signal-429-as-failure", "signal rule", "run", "hpp", [
        (SIG_5XX, "    if ((status >= 500 && status <= 599) || status == 429)\n"
                  "            return BreakerSignal::Failure;\n")]),
    ("02-signal-429-as-success", "signal rule", "run", "hpp", [
        (SIG_4XX_COND, "if (status >= 200 && status <= 499)")]),
    ("03-signal-5xx-as-success", "signal rule", "run", "hpp", [
        (SIG_5XX, "    if (status >= 500 && status <= 599)\n"
                  "            return BreakerSignal::Success;\n")]),
    ("04-signal-throttle-ignored", "signal rule", "run", "hpp", [(SIG_THROTTLED, "")]),
    ("05-signal-successdeadline-as-success", "signal rule", "run", "hpp", [
        (FAIL_GROUP_TAIL + "    case R::SuccessOverCap:",
         "    case R::ExceptionDuringSend:\n"
         "        return BreakerSignal::Failure;\n"
         "    case R::SuccessDeadline:\n"
         "    case R::SuccessOverCap:")]),
    ("06-signal-exception-as-neutral", "signal rule", "run", "hpp", [
        (FAIL_GROUP_TAIL,
         "    case R::SuccessDeadline:\n"
         "        return BreakerSignal::Failure;\n"
         "    case R::ExceptionDuringSend:\n"
         "        return BreakerSignal::Neutral;\n")]),
    ("07-signal-unresolved-as-neutral", "signal rule", "run", "hpp", [
        ("    case R::DestinationUnresolved:\n    case R::DeadlineExceeded:",
         "    case R::DeadlineExceeded:"),
        ("    case R::DestinationRefused:",
         "    case R::DestinationRefused:\n    case R::DestinationUnresolved:")]),
    ("08-signal-complete-above-599", "signal rule", "run", "hpp", [
        ("if (status >= 500 && status <= 599)", "if (status >= 500)")]),
    # ---- the failure run while Closed
    ("09-run-threshold-off-by-one", "failure run", "run", "cpp", [
        ("if (entry.failures >= config_.failure_threshold) {",
         "if (entry.failures > config_.failure_threshold) {")]),
    ("10-run-window-ignored", "failure run", "run", "cpp", [
        ("if (entry.failures == 0 || now - entry.last_failure > config_.failure_window)",
         "if (entry.failures == 0)")]),
    ("11-run-window-inclusive", "failure run", "run", "cpp", [
        ("now - entry.last_failure > config_.failure_window",
         "now - entry.last_failure >= config_.failure_window")]),
    ("12-run-success-does-not-reset", "failure run", "run", "cpp", [
        (CLOSED_SUCCESS_BLOCK,
         "            if (signal == BreakerSignal::Success)\n"
         "                return t;\n")]),
    ("13-run-neutral-resets", "failure run", "run", "cpp", [
        (CLOSED_NEUTRAL_THEN_SUCCESS,
         "            if (signal == BreakerSignal::Neutral) {\n"
         "                if (found != entries_.end())\n"
         "                    entries_.erase(found);\n"
         "                return t;\n"
         "            }\n"
         "            if (signal == BreakerSignal::Success) {")]),
    ("14-run-neutral-counts", "failure run", "run", "cpp", [
        (CLOSED_NEUTRAL_THEN_SUCCESS, "            if (signal == BreakerSignal::Success) {")]),
    ("15-run-first-open-time-now", "failure run", "run", "cpp", [
        ("entry.open_until = now + open_for;\n                t.changed = true;",
         "entry.open_until = now;\n                t.changed = true;")]),
    ("16-run-first-open-trips-zero", "failure run", "run", "cpp", [
        ("entry.trips = 1;", "entry.trips = 0;")]),
    # ---- Open: only the trial changes it
    ("17-open-stale-failure-extends", "open", "run", "cpp", [
        (CLOSED_GUARD,
         "            if (found != entries_.end() && found->second.state != CircuitState::Closed &&\n"
         "                signal != BreakerSignal::Failure)\n"
         "                return t;\n")]),
    ("18-open-stale-success-closes", "open", "run", "cpp", [
        (CLOSED_GUARD,
         "            if (found != entries_.end() && found->second.state != CircuitState::Closed &&\n"
         "                signal != BreakerSignal::Success)\n"
         "                return t;\n")]),
    ("19-open-deferral-wait-zero", "open", "run", "cpp", [
        ("out.wait = std::chrono::ceil<std::chrono::milliseconds>(entry.open_until - now);",
         "out.wait = std::chrono::milliseconds{0};")]),
    ("20-open-due-time-inclusive", "open", "run", "cpp", [
        ("if (now < entry.open_until) {", "if (now <= entry.open_until) {")]),
    ("21-open-trial-transition-unreported", "open", "run", "cpp", [
        ("            out.transition.changed = true;\n", "")]),
    # ---- HalfOpen: exactly one trial
    ("22-trial-granted-twice", "trial", "run", "cpp", [(HALF_OPEN_HELD, "if (false) {")]),
    ("23-trial-lease-never-expires", "trial", "run", "cpp", [
        (HALF_OPEN_HELD, "if (entry.trial_out) {")]),
    ("24-trial-lease-zero", "trial", "run", "cpp", [
        ("entry.lease_until = now + config_.trial_lease;", "entry.lease_until = now;")]),
    ("25-trial-release-does-not-free", "trial", "run", "cpp", [
        ("entry.trial_id == trial)\n            entry.trial_out = false;",
         "entry.trial_id == trial)\n            (void)0;")]),
    ("26-trial-release-ignores-id", "trial", "run", "cpp", [
        ("entry.state == CircuitState::HalfOpen && entry.trial_out && entry.trial_id == trial)",
         "entry.state == CircuitState::HalfOpen && entry.trial_out)")]),
    ("27-trial-result-ignores-id", "trial", "run", "cpp", [
        (TRIAL_ID_CHECK,
         "if (entry.state != CircuitState::HalfOpen || !entry.trial_out)")]),
    ("28-trial-neutral-holds-slot", "trial", "run", "cpp", [
        (TRIAL_SLOT_THEN_NEUTRAL,
         "        entry.last_touch = now;\n"
         "        if (signal == BreakerSignal::Neutral)\n"
         "            return t;\n"
         "        entry.trial_out = false;\n")]),
    ("29-trial-neutral-counts-as-failure", "trial", "run", "cpp", [(TRIAL_NEUTRAL, "")]),
    ("30-trial-success-keeps-entry", "trial", "run", "cpp", [
        ("t.to = CircuitState::Closed;\n            entries_.erase(found);\n",
         "t.to = CircuitState::Closed;\n")]),
    ("31-trial-failure-no-doubling", "trial", "run", "cpp", [
        ("++entry.trips;\n        entry.state = CircuitState::Open;",
         "entry.state = CircuitState::Open;")]),
    ("32-trial-defer-uses-open-base", "trial", "run", "cpp", [
        ("std::chrono::duration_cast<std::chrono::milliseconds>(config_.half_open_defer)",
         "std::chrono::duration_cast<std::chrono::milliseconds>(config_.open_base)")]),
    # ---- the open time
    ("33-duration-cap-removed", "open time", "run", "cpp", [
        (D_CAP_BREAK, ""), (D_CAP_GUARD, ""), (D_FINAL_MIN, "    return d;")]),
    ("34-duration-final-min-removed", "open time", "run", "cpp", [
        (D_FINAL_MIN, "    return d;")]),
    ("35-duration-doubling-unclamped", "open time", "run", "cpp", [
        (D_DOUBLINGS, "(trips > 0 ? trips - 1 : std::size_t{0})")]),
    ("36-duration-linear-growth", "open time", "run", "cpp", [
        ("d += d;", "d += config.open_base;")]),
    # ---- leader term
    ("37-epoch-clear-removed", "leader term", "run", "cpp", [
        ("    entries_.clear();\n    epoch_ = epoch;", "    epoch_ = epoch;")]),
    ("38-epoch-generation-not-bumped", "leader term", "run", "cpp", [
        ("    epoch_ = epoch;\n    ++generation_;", "    epoch_ = epoch;")]),
    ("39-epoch-lower-tracked", "leader term", "run", "cpp", [
        ("        if (key.epoch < epoch_)\n"
         "            return out; // a late worker of an older term: not tracked\n", "")]),
    ("40-epoch-zero-tracked", "leader term", "run", "cpp", [
        ("if (key.epoch <= 0)", "if (key.epoch < 0)")]),
    ("41-clear-generation-not-bumped", "leader term", "run", "cpp", [
        ("        entries_.clear();\n        ++generation_;\n",
         "        entries_.clear();\n")]),
    ("42-stale-generation-accepted", "leader term", "run", "cpp", [
        ("        if (generation != generation_)\n"
         "            return t; // the table was emptied since this permit was issued\n", "")]),
    # ---- bounds
    ("43-bounds-table-unbounded", "bounds", "run", "cpp", [(ROOM_EARLY, "    return true;\n")]),
    ("44-bounds-no-idle-eviction", "bounds", "run", "cpp", [(ROOM_ERASE, "    (void)idle;\n")]),
    ("45-bounds-idle-boundary-inclusive", "bounds", "run", "cpp", [
        ("now - kv.second.last_touch > idle", "now - kv.second.last_touch >= idle")]),
    ("46-bounds-untracked-counted", "bounds", "run", "cpp", [(ROOM_COUNTED, "")]),
    # ---- append_open and counts
    ("47-append-open-lists-due", "claim feed", "run", "cpp", [
        (APPEND_COND, "if (entry.state == CircuitState::Open)")]),
    ("48-append-open-lists-half-open", "claim feed", "run", "cpp", [
        (APPEND_COND, "if (entry.state != CircuitState::Closed && now < entry.open_until)")]),
    ("49-append-open-omits-open", "claim feed", "run", "cpp", [
        (APPEND_COND, "if (entry.state == CircuitState::HalfOpen && now < entry.open_until)")]),
    ("58-append-open-newer-epoch-ignored", "claim feed", "run", "cpp", [
        (APPEND_NEWER, "")]),
    ("59-append-open-older-epoch-listed", "claim feed", "run", "cpp", [
        (APPEND_OLDER, "")]),
    ("50-counts-half-open-as-open", "claim feed", "run", "cpp", [
        ("++c.half_open;", "++c.open;")]),
    # ---- the permit
    ("51-permit-destructor-does-not-release", "permit", "run", "cpp", [
        ("CircuitPermit::~CircuitPermit() noexcept {\n    release();\n}",
         "CircuitPermit::~CircuitPermit() noexcept {\n}")]),
    ("52-permit-move-assign-does-not-release", "permit", "run", "cpp", [
        ("    if (this != &other) {\n        release();\n", "    if (this != &other) {\n")]),
    ("53-permit-resolve-not-spent", "permit", "run", "cpp", [
        ("    OutboundCircuitBreaker* const owner = std::exchange(owner_, nullptr);\n"
         "    if (owner == nullptr)\n"
         "        return {};",
         "    OutboundCircuitBreaker* const owner = owner_;\n"
         "    if (owner == nullptr)\n"
         "        return {};")]),
    ("54-permit-move-copies-owner", "permit", "run", "cpp", [
        ("owner_(std::exchange(other.owner_, nullptr))", "owner_(other.owner_)")]),
    # ---- metrics
    ("55-metrics-deferred-unseeded", "metrics", "run", "cpp", [
        ("    m.counter(kDeferredMetric);\n", "")]),
    ("56-metrics-gauge-unseeded", "metrics", "run", "cpp", [
        ("    for (const char* state : {\"open\", \"half_open\"})\n"
         "        m.gauge(kConnectionsMetric, {{\"state\", state}});\n", "")]),
    ("57-metrics-help-not-ascii", "metrics", "run", "cpp", [
        ("Outbound send results counted by the circuit breaker, by signal",
         "Outbound send results counted by the circuit breaker — by signal")]),
    # ---- snapshot (read only)
    ("60-snapshot-epoch-not-compared", "snapshot", "run", "cpp", [(SNAP_EPOCH, "")]),
    ("61-snapshot-newer-reader-answered", "snapshot", "run", "cpp", [
        (SNAP_EPOCH, "    if (epoch < epoch_) {\n        return rows;\n    }\n")]),
    ("62-snapshot-older-reader-answered", "snapshot", "run", "cpp", [
        (SNAP_EPOCH, "    if (epoch > epoch_) {\n        return rows;\n    }\n")]),
    ("63-snapshot-retry-in-floors", "snapshot", "run", "cpp", [
        ("std::chrono::ceil<std::chrono::seconds>(entry.open_until - now)",
         "std::chrono::floor<std::chrono::seconds>(entry.open_until - now)")]),
    ("64-snapshot-retry-in-rounds", "snapshot", "run", "cpp", [
        ("std::chrono::ceil<std::chrono::seconds>(entry.open_until - now)",
         "std::chrono::round<std::chrono::seconds>(entry.open_until - now)")]),
    ("65-snapshot-retry-in-not-clamped", "snapshot", "run", "cpp", [
        ("if (entry.state == CircuitState::Open && entry.open_until > now) {\n"
         "            row.retry_in",
         "if (entry.state == CircuitState::Open) {\n"
         "            row.retry_in")]),
    ("66-snapshot-state-always-closed", "snapshot", "run", "cpp", [
        ("row.state = entry.state;", "row.state = CircuitState::Closed;")]),
    ("67-snapshot-failures-dropped", "snapshot", "run", "cpp", [
        ("        row.failures = entry.failures;\n        row.trips", "        row.trips")]),
    ("68-snapshot-trips-dropped", "snapshot", "run", "cpp", [
        ("        row.trips = entry.trips;\n", "")]),
    ("69-snapshot-closed-runs-omitted", "snapshot", "run", "cpp", [
        ("        rows.push_back(row);\n",
         "        if (entry.state != CircuitState::Closed)\n            rows.push_back(row);\n")]),
    ("70-snapshot-unordered", "snapshot", "run", "cpp", [
        ("    std::ranges::sort(rows, {}, &CircuitSnapshotRow::connection_id);\n", "")]),
]

# Mutants of the sender wiring: (name, property, "gate", target, [(old, new), ...]) with target
# "sender_cpp" or "sender_hpp". Each patches the real sender text in memory and is killed when the
# breaker's lexical gate, clean on the real tree, reports a finding on the patched text.
ADMIT_BLOCK = "        if (!admit_circuit())\n            return BeforeSend::Stop;\n"
PACER_IF = "        if (const auto wait = pacer_.wait_needed(rec_.connection_id, now());\n"
INTENT_TRIED = "        intent_tried_ = true;\n"
INTENT_REFUSED = ('            spdlog::info("outbound_sender: request {}: the intent was refused; not sent", '
                  'rec_.id);\n'
                  "            return BeforeSend::Stop;\n"
                  "        }\n")
PROCEED = INTENT_REFUSED + "        return BeforeSend::Proceed;\n"
SNAPSHOT_LINE = "        const Connection& snapshot = *connection;\n"
NOTE_RESULT = ("            note_circuit(breaker_signal(result.core.outcome, result.core.reason, "
               "result.core.status,\n"
               "                                        mapped.throttled));\n")
AFTER_NOTE = "            // The circuit signal above is the send's own result."
MAP_LINE = "            const MappedResult mapped =\n                check ? map_probe_result(probe_in, jitter_) : map_result(in, jitter_);\n"
THROW_NOTE = ("            note_circuit(BreakerSignal::Failure);\n"
              "            settle_with(exception_result());\n")
FEED = ("    if (deps_.circuit) {\n"
        "        // A claim or a look under a newer leader term empties the breaker before the list is "
        "read.\n"
        "        if (deps_.circuit->append_open(excluded, f.epoch, at).cleared)\n"
        "            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);\n"
        "    }\n")
CLAIM_ASK = "        const std::vector<std::int64_t> excluded = excluded_connections(*f, claimed_at);\n"
LOOK_ASK = "        const std::vector<std::int64_t> excluded = excluded_connections(*f, started);\n"
LOOK_READ = "        const auto next = deps_.backend.next_duplicate_look(*f, excluded);\n"
CLAIM_CALL = "        const auto claimed = deps_.backend.claim_next(*f, kClaimTtl, excluded);\n"
CLEAR_LINE = "                (void)deps_.circuit->clear();\n"
SEED_CALL = "    OutboundCircuitBreaker::seed_metrics(*m);\n"
FIRST_DESCRIBE = ('    m->describe(kRefusedMetric, "Outbound requests refused or held by a send-time '
                  'check, by reason",\n'
                  '                "counter");\n')
STATUS_CLASSES = 'constexpr std::string_view kStatusClasses[] = {"2xx", "3xx", "4xx", "5xx", "none"};\n'
DEPS_MEMBER = ("    std::shared_ptr<OutboundCircuitBreaker> circuit = "
               "std::make_shared<OutboundCircuitBreaker>();\n")

WIRING_MUTANTS = [
    ("w01-admission-removed", "the sender asks the breaker before a send", "gate", "sender_cpp", [
        (ADMIT_BLOCK, "")]),
    ("w02-admission-before-the-pacer", "the pacer check comes first", "gate", "sender_cpp", [
        (ADMIT_BLOCK, ""), (PACER_IF, ADMIT_BLOCK + PACER_IF)]),
    ("w03-admission-after-the-connection-read", "a deferral reads nothing", "gate", "sender_cpp", [
        (ADMIT_BLOCK, ""), (SNAPSHOT_LINE, SNAPSHOT_LINE + ADMIT_BLOCK)]),
    ("w04-admission-after-the-intent", "a deferral writes no intent or attempt row", "gate",
     "sender_cpp", [(ADMIT_BLOCK, ""), (INTENT_TRIED, INTENT_TRIED + ADMIT_BLOCK)]),
    ("w05-admission-twice", "one admission per attempt", "gate", "sender_cpp", [
        (ADMIT_BLOCK, ADMIT_BLOCK + ADMIT_BLOCK)]),
    ("w06-throttle-flag-not-passed", "a throttled answer is neutral", "gate", "sender_cpp", [
        (NOTE_RESULT + AFTER_NOTE, NOTE_RESULT.replace("mapped.throttled", "false") + AFTER_NOTE)]),
    ("w07-result-not-noted", "the send result reaches the breaker", "gate", "sender_cpp", [
        (NOTE_RESULT + AFTER_NOTE, AFTER_NOTE)]),
    ("w08-result-noted-before-the-result-table", "the breaker reads the settled facts", "gate",
     "sender_cpp", [(NOTE_RESULT + AFTER_NOTE, AFTER_NOTE), (MAP_LINE, NOTE_RESULT + MAP_LINE)]),
    ("w09-transport-throw-not-noted", "a throwing transport is a failure", "gate", "sender_cpp", [
        (THROW_NOTE, "            settle_with(exception_result());\n")]),
    ("w10-transport-throw-noted-as-success", "a throwing transport is a failure", "gate",
     "sender_cpp", [(THROW_NOTE, THROW_NOTE.replace("Failure", "Success"))]),
    ("w11-breaker-call-between-intent-and-send", "no breaker call between the intent and the send",
     "gate", "sender_cpp", [(PROCEED, INTENT_REFUSED + "        note_circuit(BreakerSignal::Neutral);\n"
                "        return BeforeSend::Proceed;\n")]),
    ("w12-claim-feed-removed", "open connections are left out of the claim", "gate", "sender_cpp", [
        (FEED, "")]),
    ("w13-claim-feed-after-the-claim", "the list is built before the claim", "gate", "sender_cpp", [
        (CLAIM_ASK + CLAIM_CALL, CLAIM_CALL + CLAIM_ASK)]),
    ("w14-claim-list-not-passed", "the claim receives the list", "gate", "sender_cpp", [
        ("claim_next(*f, kClaimTtl, excluded)", "claim_next(*f, kClaimTtl, {})")]),
    ("w15-leader-loss-clear-removed", "a replica that is not the leader holds no state", "gate",
     "sender_cpp", [(CLEAR_LINE, "")]),
    ("w16-attempt-number-fed-as-1", "the backoff grows with the claim's attempt number", "gate",
     "sender_cpp", [("in.attempt_no = rec_.attempt_no;", "in.attempt_no = 1;")]),
    ("w17-breaker-in-a-global", "the breaker belongs to the sender's dependencies", "gate",
     "sender_cpp", [(STATUS_CLASSES, STATUS_CLASSES + "OutboundCircuitBreaker g_circuit;\n")]),
    ("w18-metric-name-differs", "the sender writes the documented names", "gate", "sender_cpp", [
        ('"yuzu_server_outbound_circuit_deferred_total"',
         '"yuzu_server_outbound_circuit_skipped_total"')]),
    ("w19-audit-action-differs", "the sender writes the documented actions", "gate", "sender_cpp", [
        ('"outbound.request.circuit_closed"', '"outbound.request.circuit_shut"')]),
    ("w20-breaker-metrics-seeded-after-the-senders-own", "the breaker's series are described first",
     "gate", "sender_cpp", [(SEED_CALL, ""), (FIRST_DESCRIBE, FIRST_DESCRIBE + SEED_CALL)]),
    ("w22-claim-feed-without-the-epoch", "a claim under a newer term empties the breaker", "gate",
     "sender_cpp", [("append_open(excluded, f.epoch, at)",
                     "append_open(excluded, 0, at)")]),
    ("w23-claim-feed-gauge-not-refreshed", "the gauge follows an emptied table", "gate",
     "sender_cpp", [("            refresh_circuit_gauge(*deps_.circuit, deps_.metrics);\n    }\n"
                     "    return excluded;", "    }\n    return excluded;")]),
    ("w24-look-list-built-after-the-read", "the look's list is built before the look is read",
     "gate", "sender_cpp", [(LOOK_ASK + LOOK_READ, LOOK_READ + LOOK_ASK)]),
    ("w25-look-list-not-passed", "the look receives the list", "gate", "sender_cpp", [
        (LOOK_READ, LOOK_READ.replace("excluded)", "std::vector<std::int64_t>{})"))]),
    ("w26-look-list-asked-under-another-fence", "the look's list and read share one fence",
     "gate", "sender_cpp", [(LOOK_ASK, LOOK_ASK.replace("(*f,", "(*g,"))]),
    ("w21-sender-deps-holds-a-raw-pointer", "the breaker is shared, not borrowed", "gate",
     "sender_hpp", [(DEPS_MEMBER, "    OutboundCircuitBreaker* circuit = nullptr;\n")]),
]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patched_text(src, patches, name):
    for old, new in patches:
        n = src.count(old)
        if n != 1:
            raise ValueError(f"{name}: anchor found {n} times: {old[:70]!r}")
        src = src.replace(old, new)
    return src


# English, uncoloured compiler output.
CHILD_ENV = {**os.environ, "LC_ALL": "C", "LANG": "C", "GCC_COLORS": "", "NO_COLOR": "1"}
BUILD_TIMEOUT = 900
RUN_TIMEOUT = 600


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


def build_and_run(work, name, texts, args):
    """Build and run one copy. `texts` maps HPP_REL and CPP_REL to the text to use. Returns
    (status, failing case names, note, number of test cases run).
    status: pass | fail | build_failed | build_timeout | timeout | crashed | unparsed."""
    d = work / name
    for rel, text in texts.items():
        (d / rel.parent).mkdir(parents=True, exist_ok=True)
        (d / rel).write_text(text, encoding="utf-8")
    exe = d / "t"
    v = Path(args.vcpkg)
    cmd = ["nice", "-n", "19", args.cxx, "-std=c++23", "-O1", "-Wall", "-Wextra", "-pthread",
           "-fdiagnostics-color=never",
           "-I", str(d / "server" / "core" / "src"),
           "-I", str(REPO / "server" / "core" / "src"),
           "-I", str(REPO / "sdk" / "include"),
           "-isystem", str(v / "include"),
           str(d / CPP_REL), str(REPO / TEST_REL), "-o", str(exe),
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


def judge(st, failing, note, n, base_n):
    """Score one finished run against the baseline: ("killed" | "survived" | "error", text).
    Only a normal run (exit with parsed results, same case count as the baseline) can kill or
    survive. A timeout, a crash, unparsable output or a different case count is an ERROR."""
    if st in ("pass", "fail"):
        if n != base_n:
            return "error", f"ran {n} test cases, the baseline ran {base_n}"
        if st == "fail":
            if not failing:
                return "error", f"non-zero exit with no failing case ({note})"
            return "killed", "; ".join(failing)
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


def load_gate():
    """The breaker's lexical gate, imported from its file (never run as a test here)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("breaker_gate", REPO / GATE_REL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def wiring_srcs(gate, sources):
    """The gate's inputs: the real breaker files, the doc, the real sender text."""
    srcs = gate.sources()
    srcs[gate.SENDER_CPP] = sources["sender_cpp"]
    srcs[gate.SENDER_HPP] = sources["sender_hpp"]
    return srcs


def run_wiring(gate, sources, selected, show):
    """Judge the wiring mutants. Returns (rows, ok). The gate must be clean on the real text."""
    rows, ok = [], True
    real = wiring_srcs(gate, sources)
    clean = gate.problems(real)
    if clean:
        print("ERROR: the lexical gate reports findings on the real tree:")
        print("\n".join(clean))
        return [row("(none)", "gate baseline", "clean", "**ERROR**", "; ".join(clean)[:300], 0)], False
    for name, prop, expect, target, patches in selected:
        try:
            text = patched_text(sources[target], patches, name)
        except ValueError as e:
            ok = False
            rows.append(row(name, prop, expect, "**ERROR**", e, 0))
            print(rows[-1], flush=True)
            continue
        if text == sources[target]:
            ok = False
            rows.append(row(name, prop, expect, "**ERROR**", "the patch does not change the text", 0))
            print(rows[-1], flush=True)
            continue
        if show:
            diff = difflib.unified_diff(sources[target].splitlines(), text.splitlines(),
                                        lineterm="", n=1)
            print("\n".join(diff))
            print()
        mutated = dict(real)
        mutated[gate.SENDER_CPP if target == "sender_cpp" else gate.SENDER_HPP] = text
        found = gate.problems(mutated)
        if found:
            rows.append(row(name, prop, expect, "killed (gate)", found[0], 0))
        else:
            ok = False
            rows.append(row(name, prop, expect, "**SURVIVED**", "the gate reports nothing", 0))
        print(rows[-1], flush=True)
    return rows, ok


def dry_run(sources, selected, wiring, show):
    """Check every anchor of every selected mutant, without building, and judge the wiring
    mutants (they need no build). True when all are fine."""
    names = [m[0] for m in MUTANTS] + [m[0] for m in WIRING_MUTANTS]
    ok = len(names) == len(set(names))
    if not ok:
        print("ERROR: duplicate mutant names")
    for name, prop, expect, target, patches in selected:
        src = sources[target]
        try:
            text = patched_text(src, patches, name)
        except ValueError as e:
            ok = False
            print(f"ERROR {e}")
            continue
        if text == src:
            ok = False
            print(f"ERROR {name}: the patch does not change the text")
            continue
        print(f"ok    {name} ({TARGETS[target].name}, {len(patches)} patch(es))")
        if show:
            diff = difflib.unified_diff(src.splitlines(), text.splitlines(), lineterm="", n=1)
            print("\n".join(diff))
            print()
    print(f"{len(selected)} core mutants, "
          f"{'all anchors found exactly once' if ok else 'NOT OK'}")
    _, wok = run_wiring(load_gate(), sources, wiring, show)
    print(f"{len(wiring)} wiring mutants, "
          f"{'all killed by the gate' if wok else 'NOT OK'}")
    return ok and wok


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vcpkg", default=str(REPO / "vcpkg_installed" / "x64-linux"))
    ap.add_argument("--cxx", default="g++")
    ap.add_argument("--only")
    ap.add_argument("--keep", action="store_true", help="keep the temporary directory")
    ap.add_argument("--report", help="also write the markdown table here")
    ap.add_argument("--dry-run", action="store_true", help="check the anchors; build nothing")
    ap.add_argument("--show", action="store_true", help="with --dry-run, print each patch")
    args = ap.parse_args()

    paths = [REPO / HPP_REL, REPO / CPP_REL, REPO / TEST_REL, REPO / GATE_REL,
             REPO / SENDER_HPP_REL, REPO / SENDER_CPP_REL]
    selected = [m for m in MUTANTS if not args.only or args.only in m[0]]
    wiring_sel = [m for m in WIRING_MUTANTS if not args.only or args.only in m[0]]
    if not selected and not wiring_sel:
        print(f"error: --only {args.only!r} matches no mutant", file=sys.stderr)
        sys.exit(2)
    sources = {"hpp": paths[0].read_text(encoding="utf-8"),
               "cpp": paths[1].read_text(encoding="utf-8"),
               "sender_hpp": paths[4].read_text(encoding="utf-8"),
               "sender_cpp": paths[5].read_text(encoding="utf-8")}
    if args.dry_run:
        sys.exit(0 if dry_run(sources, selected, wiring_sel, args.show) else 1)
    if args.report:
        rp = Path(args.report).resolve()
        if rp in [p.resolve() for p in paths + [Path(__file__)]] or \
                (REPO / "server").resolve() in rp.parents:
            print(f"error: --report {args.report} is one of the inputs or under server/",
                  file=sys.stderr)
            sys.exit(2)
    partial = len(selected) < len(MUTANTS) or len(wiring_sel) < len(WIRING_MUTANTS)

    before = [sha256(p) for p in paths]
    commit = git_state(paths + [Path(__file__)])
    work = Path(tempfile.mkdtemp(prefix="yuzu_test_circuit_breaker_mutants_"))
    lines = ["| Mutant | Property | Expect | Result | Killing cases / note | Time (s) |",
             "|---|---|---|---|---|---|"]
    ok = True
    base_ok = False
    base_n = 0
    try:
        t0 = time.monotonic()
        if selected:
            st, failing, note, base_n = build_and_run(
                work, "baseline", {HPP_REL: sources["hpp"], CPP_REL: sources["cpp"]}, args)
        else:  # only wiring mutants selected: nothing to build
            st, failing, note, base_n = "pass", [], "", 1
        base_ok = st == "pass" and base_n >= 1
        ok = base_ok
        if base_ok:
            base_note = f"all pass ({base_n} test cases)"
        elif st == "pass":
            base_note = "no test case ran"
        else:
            base_note = "; ".join(failing) or " ".join(note.split())[-300:] or "-"
        lines.append(row("(none)", "baseline", "pass", "all pass" if base_ok else st.upper(),
                         base_note, f"{time.monotonic() - t0:.0f}"))
        print(lines[-1], flush=True)
        for name, prop, expect, target, patches in (selected if base_ok else []):
            t0 = time.monotonic()
            try:
                text = patched_text(sources[target], patches, name)
            except ValueError as e:
                ok = False
                lines.append(row(name, prop, expect, "**ERROR**", e, 0))
                print(lines[-1], flush=True)
                continue
            texts = {HPP_REL: sources["hpp"], CPP_REL: sources["cpp"]}
            texts[TARGETS[target]] = text
            st, failing, note, n = build_and_run(work, name, texts, args)
            killed = False
            if st == "build_failed":
                verdict = "**ERROR**"
                note = "BUILD FAILED: " + " ".join(note.split())[-300:]
            else:
                kind, note = judge(st, failing, note, n, base_n)
                if kind == "killed":
                    killed = True
                    verdict = "killed (run)"
                elif kind == "survived":
                    verdict = "**SURVIVED**"
                else:
                    verdict = "**ERROR**"
            ok = ok and killed
            lines.append(row(name, prop, expect, verdict, note, f"{time.monotonic() - t0:.0f}"))
            print(lines[-1], flush=True)
        if base_ok and wiring_sel:
            wrows, wok = run_wiring(load_gate(), sources, wiring_sel, False)
            lines += wrows
            ok = ok and wok
    finally:
        after = [sha256(p) for p in paths]
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
    if after != before:
        print("FATAL: a real file changed during the run", file=sys.stderr)
        sys.exit(2)
    wiring = (f"core mutants: {len(selected)} judged by building and running the unit test; "
              f"wiring mutants: {len(wiring_sel)} judged by the lexical gate on the patched sender "
              "text (a text kill, not a behaviour kill)")
    if not base_ok:
        headline = "**NOT OK**: the baseline did not pass; no mutant was run"
    elif partial:
        headline = (f"PARTIAL RUN (--only {args.only}): {len(selected)} of {len(MUTANTS)} core and "
                    f"{len(wiring_sel)} of {len(WIRING_MUTANTS)} wiring mutants run, "
                    + ("all killed" if ok else "**NOT OK**") + "; not a full result")
    else:
        headline = (f"ALL MUTANTS KILLED ({len(selected)} core, baseline passes {base_n} test "
                    f"cases; {len(wiring_sel)} wiring)" if ok else "**NOT OK**")
    txt = "\n".join(lines) + "\n\n" + headline + "\n" + wiring + "\n"
    print(txt)
    if args.keep:
        print("kept", work)
    if args.report:
        Path(args.report).write_text(
            f"# circuit breaker mutation run {time.strftime('%Y-%m-%dT%H:%M:%S')}\n\n"
            f"commit {commit}\n\n"
            "sha256 " + ", ".join(f"{p.name} {h}" for p, h in zip(paths, before)) + "\n\n" + txt,
            encoding="utf-8")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    os.umask(0o077)
    main()
