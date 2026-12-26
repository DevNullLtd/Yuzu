#!/usr/bin/env python3
"""Mutation suite for the outbound request retention: the three
guarded passes (payload drop, request prune, tombstone prune), the shared helper's update mode, the
two timestamp expressions, the migrations, the dedup tombstone trigger, the key lookup that answers
from it and the queue gauge refresh.

Each mutant is one patch (or a few, on different files) applied to a COPY of the server sources in
a fresh temporary directory. The sources under test (the retention and the store, and the shared
clock-guard helper) and the three test files (the retention cases, the request store cases and
the helper's cases) are compiled with the compile commands of an existing build directory, the
runner's own main, and linked against that build's libraries; only those objects come from the
copy. The real files are
only ever read: their SHA-256 is checked before and after.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.
  * The retention test copy compiled here has its STATIC_REQUIRE lines made run-time REQUIRE lines
    (in the baseline too), so that a mutant of a window or a cap fails the case that pins it
    instead of failing to compile.
  * The lexical mutants (wiring, drain order, the migrations and the one that equals a build mutant
    in behaviour) are judged by the retention gate (tests/test_outbound_retention_lexical.py) on
    patched text, as the wiring mutants of the sibling suite are judged by the seam gate: KILLED
    when the gate is clean on the real tree and reports a finding on the patched one. No build.

Patches find their anchors in the token stream of the real files (the helpers of the gate), so a
change of layout does not move them; the few that are text patterns name the text they match.
Every anchor must occur exactly once or the mutant is an ERROR.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_retention_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
                                     [--baseline-only] [--check-anchors]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.

  --baseline-only   build, link and run the unmodified copy, print its case count, and stop (no
                    mutant). Run it as soon as the suite is written or changed, before a final run:
                      YUZU_TEST_POSTGRES_DSN=... nice -n 19 python3 \
                        tests/unit/server/mutants/outbound_retention_mutants.py \
                        --build DIR --baseline-only --report FILE
  --check-anchors   no build and no database: resolve every patch of every mutant against the real
                    files (an anchor that is not found exactly once is an ERROR) and judge the
                    lexical mutants. Needs no --build.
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


G = _load("outbound_retention_gate", REPO / "tests/test_outbound_retention_lexical.py")
SIBLING = _load("outbound_request_mutants_sibling", HERE / "outbound_request_mutants.py")
Build = SIBLING.Build  # the compile and link commands of an existing build directory

SOURCES = tuple(f"{SRC}/{n}.cpp" for n in ("outbound_request_retention", "outbound_request_store",
                                           "pg/pg_retention_guard"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(
    f"tests/unit/server/{n}.cpp" for n in ("test_outbound_request_retention",
                                           "test_outbound_request_store",
                                           "test_pg_retention_guard"))

RET_HPP, RET_CPP = "outbound_request_retention.hpp", "outbound_request_retention.cpp"
STORE_HPP, STORE_CPP = "outbound_request_store.hpp", "outbound_request_store.cpp"
GUARD_CPP = "pg/pg_retention_guard.cpp"
SERVER = "server.cpp"
# The `.store_label` of each pass's spec: told apart by it, as the payload and the request pass
# name the same table.
PAYLOAD = "outbound_request_store.payload"
REQ = "outbound_request_store.request"
TOMB = "outbound_request_store.dedup_tombstone"


# --- patch helpers: each returns a function text -> text that raises ValueError on a bad anchor ---
def _values():
    """Constants of the real retention files, so a spec's target resolves through them."""
    defs, types = {}, {}
    for rel in (G.STORE_HPP, G.RETENTION_HPP, G.RETENTION_CPP):
        d, t = G.const_defs(G.tokenize((REPO / rel).read_text(encoding="utf-8")))
        for k, v in d.items():
            defs.setdefault(k, v)
            types.setdefault(k, t[k])
    return G.Values(defs, types)


def sub_once(pattern, repl, flags=0):
    """Replace the one match of regex `pattern`."""
    def fn(text):
        found = list(re.finditer(pattern, text, flags))
        if len(found) != 1:
            raise ValueError(f"anchor found {len(found)} times: {pattern[:70]!r}")
        m = found[0]
        return text[:m.start()] + (m.expand(repl) if isinstance(repl, str) else repl(m)) + text[m.end():]
    return fn


def replace_once(old, new):
    def fn(text):
        if text.count(old) != 1:
            raise ValueError(f"anchor found {text.count(old)} times: {old[:70]!r}")
        return text.replace(old, new)
    return fn


def set_const(name, new_init):
    """Replace the initialiser of constant `name` with the C++ text `new_init`."""
    def fn(text):
        defs, _ = G.const_defs(G.tokenize(text))
        if name not in defs:
            raise ValueError(f"constant {name} is not defined here")
        value = defs[name]
        return text[:value[0].pos] + new_init + text[value[-1].end:]
    return fn


def edit_sql_const(name, edit):
    """Replace the string constant `name` by a literal holding edit(old text); `edit` must change
    it."""
    def fn(text):
        toks = G.tokenize(text)
        defs, _ = G.const_defs(toks)
        if name not in defs:
            raise ValueError(f"constant {name} is not defined here")
        value = defs[name]
        old = "".join(t.text for t in value if t.kind == "str")
        new = edit(old)
        if new == old:
            raise ValueError(f"the edit of {name} changed nothing")
        return text[:value[0].pos] + 'R"MUT(' + new + ')MUT"' + text[value[-1].end:]
    return fn


def drop_literal(literal, replacement='""'):
    """Replace the one string literal token whose text is exactly `literal` with the C++ text
    `replacement` (an empty literal by default). Comments are not tokens, so a comment that holds
    the same words is not an anchor."""
    def fn(text):
        hits = [t for t in G.tokenize(text) if t.kind == "str" and t.text == literal]
        if len(hits) != 1:
            raise ValueError(f"anchor found {len(hits)} times: {literal!r}")
        return text[:hits[0].pos] + replacement + text[hits[0].end:]
    return fn


def remove_budget_check(name):
    """The `&& !outbound::drain_budget_spent(... <name>_drain_start)` term of one drain loop."""
    return sub_once(r"\s*&&\s*!\s*outbound::drain_budget_spent\(\s*std::chrono::steady_clock::now\(\)"
                    r"\s*-\s*" + name + r"_drain_start\s*\)", "")


def drain_header(name, **edits):
    """One drain loop's header `for (int drain = 0; drain < kPruneDrainPasses && !stop_requested_...
    && !drain_budget_spent(... <name>_drain_start); ++drain)` with one of its parts replaced: `start`
    (the 0), `cmp` (the `<`), `join` (the first `&&`), `bang` (the `!` of the stop check) or `inc`
    (the `++drain`)."""
    pattern = (r"(for\s*\(\s*int\s+drain\s*=\s*)(0)(\s*;\s*drain\s*)(<)(\s*outbound::kPruneDrainPasses\s*)"
               r"(&&)(\s*)(!)(\s*stop_requested_\s*\.\s*load\s*\(\s*std::memory_order_acquire\s*\)\s*"
               r"&&\s*!\s*outbound::drain_budget_spent\s*\(\s*std::chrono::steady_clock::now\s*\(\s*\)"
               r"\s*-\s*" + name + r"_drain_start\s*\)\s*;\s*)(\+\+drain)(\s*\))")
    parts = {2: "start", 4: "cmp", 6: "join", 8: "bang", 10: "inc"}  # group number -> part
    unknown = set(edits) - set(parts.values())
    if unknown:
        raise ValueError(f"unknown part {unknown}")

    def repl(m):
        return "".join(edits.get(parts.get(i), g) for i, g in enumerate(m.groups(), 1))
    return sub_once(pattern, repl)


# The result variable and the cap of each drain loop's break in server.cpp.
DRAIN_BREAKS = (("payload", "dropped", "kPayloadDropCapPerPass"),
                ("request", "pruned", "kRowPruneCapPerPass"),
                ("tombstone", "pruned", "kTombstonePruneCapPerPass"))


def break_not_equal_flipped(var, cap):
    """The `!=` of one drain loop's `if (<var> != outbound::<cap>) break;` made `==`."""
    return sub_once(r"(if\s*\(\s*" + var + r"\s*)!=(\s*outbound::" + cap + r"\s*\))", r"\1==\2")


def break_condition_removed(var, cap):
    """The condition of one drain loop's break removed: the loop ends after its first statement."""
    return sub_once(r"if\s*\(\s*" + var + r"\s*!=\s*outbound::" + cap + r"\s*\)\s*break\s*;",
                    "break;")


def _spec_field(text, target, field):
    """The value tokens of .field of the one spec whose .store_label is `target`."""
    toks = G.tokenize(text)
    values = _values()
    hits = [b for b in G.spec_blocks(toks)
            if values.string_of(b["fields"].get("store_label", [])) == target]
    if len(hits) != 1:
        raise ValueError(f"expected one spec for {target}, found {len(hits)}")
    value = hits[0]["fields"].get(field)
    if not value:
        raise ValueError(f"the spec for {target} has no .{field}")
    return value


def set_field(target, field, new_text):
    """Replace the value of .field in the spec whose store label is `target`."""
    def fn(text):
        value = _spec_field(text, target, field)
        repl = new_text(text[value[0].pos:value[-1].end]) if callable(new_text) else new_text
        return text[:value[0].pos] + repl + text[value[-1].end:]
    return fn


def copy_field(target, field, from_target):
    """Give the spec of `target` the text of the same field of the spec of `from_target`."""
    def fn(text):
        src = _spec_field(text, from_target, field)
        text_of_src = text[src[0].pos:src[-1].end]
        return set_field(target, field, text_of_src)(text)
    return fn


def neutralise_assert(prefix):
    """The static_assert that names a constant starting with `prefix` made always true, so a
    shortened window compiles; with the assert in place the mutant would be a build error."""
    def fn(text):
        toks = G.tokenize(text)
        for i, t in enumerate(toks):
            if t.kind == "id" and G.base(t.text) == "static_assert" and toks[i + 1].text == "(":
                inner = toks[i + 2:G.match_close(toks, i + 1)]
                if any(x.kind == "id" and G.base(x.text).startswith(prefix) for x in inner):
                    return text[:toks[i + 1].end] + "true || " + text[toks[i + 1].end:]
        raise ValueError(f"no static_assert on {prefix} here")
    return fn


def swap_calls(first, second):
    """The two identifiers `first` and `second` exchanged wherever they occur as names (each must
    occur exactly once), so the drains run in the other order."""
    def fn(text):
        for name in (first, second):
            if len(re.findall(r"\b" + name + r"\b", text)) != 1:
                raise ValueError(f"{name} does not occur exactly once")
        marker = "@@SWAP@@"
        return (text.replace(first, marker).replace(second, first).replace(marker, second))
    return fn


def remove_job_assertion(text):
    toks = G.tokenize(text)
    block = G.server_block(toks)
    if isinstance(block, str):
        raise ValueError(block)
    a = block["assert_idx"]
    end = toks[a + 3].end  # YUZU_ASSERT_BACKGROUND_JOB ( "name" )
    if toks[a + 4].text == ";":
        end = toks[a + 4].end
    return text[:toks[a].pos] + text[end:]


def remove_stop_checks(text):
    toks = G.tokenize(text)
    block = G.server_block(toks)
    if isinstance(block, str):
        raise ValueError(block)
    lo, hi = toks[block["header"]].pos, toks[block["scope"][1]].end
    region, n = re.subn(r"!\s*stop_requested_\s*\.\s*load\s*\([^)]*\)", "true", text[lo:hi])
    if n == 0:
        raise ValueError("no stop_requested_ check in the retention block")
    return text[:lo] + region + text[hi:]


def retention_reset_after_store(text):
    toks = G.tokenize(text)
    resets = G.member_call(toks, "outbound_request_retention_", "reset")
    stores = G.member_call(toks, "outbound_request_store_", "reset")
    if len(resets) != 1 or not stores:
        raise ValueError("expected one retention reset and a request store reset")
    r, s = resets[0], stores[-1]
    r_end = toks[G.match_close(toks, r + 3)].end
    if toks[G.match_close(toks, r + 3) + 1].text == ";":
        r_end = toks[G.match_close(toks, r + 3) + 1].end
    s_end = toks[G.match_close(toks, s + 3) + 1].end
    stmt = text[toks[r].pos:r_end]
    if not s > r:
        raise ValueError("the retention is not reset before the store")
    return text[:toks[r].pos] + text[r_end:s_end] + " " + stmt + text[s_end:]


REQUEST_ONLY_LOOKUP = ('"SELECT id::text, state, encode(payload_digest, \'hex\') '
                       'FROM outbound_request_store.request '
                       'WHERE namespace_key = decode($1, \'hex\') AND caller_key = $2"')

# The SET list of the payload pass, as the retention file holds it.
PAYLOAD_SET = '"variables = \'\'::bytea, payload_dropped_at = now()"'


def payload_set(new_text):
    """kPayloadDropSetSql with the C++ text `new_text` as its value."""
    return set_const("kPayloadDropSetSql", new_text)


def drop_queued_state_filter(text):
    """refresh_queued_gauges sets every state it was given, not only the queued ones."""
    return sub_once(r"(void OutboundRequestStore::refresh_queued_gauges\(\) const \{.*?)"
                    r"if \(!counts_toward_queue\(state\)\)\s*continue;", r"\1", re.S)(text)


ENQUEUE_REFRESH = (r'(state_name\(outcome\.state\)\}\}\}\)\s*\.increment\(\);\s*)'
                   r'refresh_queued_gauges\(\);')

# The whole state filter of a prune or payload-drop expression: the ended-state list and the `dead`
# arm that holds a request with an ordering key back (PR 2.3), with the AND that follows them.
STATE_FILTER_RE = (r"\(\s*state\s+IN\s*\([^)]*\)\s*OR\s*\(\s*state\s*=\s*'dead'\s+AND\s+"
                   r"ordering_key\s+IS\s+NULL\s*\)\s*\)\s*AND\s+")

# name, [(candidate files under server/core/src, patch, required)]
MUTANTS = [
    # 1 the row window shortened to one day (a row would then be deleted before its payload is
    # dropped, so the row-after-payload assert is neutralised too)
    ("01-row-window-1-day", [
        ((RET_HPP, RET_CPP), set_const("kRowRetention", "std::chrono::hours{24}"), True),
        ((RET_HPP, RET_CPP), neutralise_assert("kRowRetention"), True)]),
    # 2 the state filter removed from the prune expression: a request that has not ended is prunable
    ("02-state-filter-removed", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(STATE_FILTER_RE, "", s, count=1)),
         True)]),
    # 3 an ended request whose audit row is owed is prunable
    ("03-audit-owed-not-excluded", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(r"\s*AND\s+NOT\s+audit_owed\b", "", s, count=1)),
         True)]),
    ("03b-submit-audit-owed-not-excluded", [
        ((STORE_HPP,), edit_sql_const(
            "kPrunableAtSql", lambda s: re.sub(r"\s*AND\s+NOT\s+submit_audit_owed\b", "", s, count=1)),
         True)]),
    # 4, 5 a missing anchor proceeds instead of declining
    ("04-request-pass-proceeds-without-an-anchor", [
        ((RET_CPP,), set_field(REQ, "missing_anchor",
                               lambda old: old.replace("Decline", "Proceed")), True)]),
    ("05-tombstone-pass-proceeds-without-an-anchor", [
        ((RET_CPP,), set_field(TOMB, "missing_anchor",
                               lambda old: old.replace("Decline", "Proceed")), True)]),
    # 6 the cap removed (set to a billion rows)
    ("06-request-cap-removed", [
        ((RET_CPP,), set_field(REQ, "cap_per_pass", "1'000'000'000"), True)]),
    # 7 the trigger body does nothing
    ("07-trigger-body-does-nothing", [
        ((STORE_CPP,), sub_once(r"IF\s+OLD\.caller_key\s+IS\s+NOT\s+NULL",
                                "IF false AND OLD.caller_key IS NOT NULL"), True)]),
    # 8 the trigger writes the namespace key where the payload digest belongs (both 32 bytes)
    ("08-trigger-writes-the-wrong-digest-column", [
        ((STORE_CPP,), sub_once(r"\bOLD\.payload_digest\b", "OLD.namespace_key"), True)]),
    # 9 the trigger tombstones a request that has not ended (the state test is removed)
    ("09-trigger-tombstones-any-state", [
        ((STORE_CPP,), sub_once(r"AND\s+OLD\.state\s+IN(?:\s|\")+\([^)]*\)\s*THEN", "THEN"), True)]),
    # 10 enqueue reads the live request only; 11 find_by_key reads the live request only
    ("10-enqueue-ignores-the-tombstone", [
        ((STORE_CPP,), replace_once("conn, kKeyLookupSql,", "conn, " + REQUEST_ONLY_LOOKUP + ","),
         True)]),
    ("11-find-by-key-ignores-the-tombstone", [
        ((STORE_CPP,), replace_once("lease.get(), kKeyLookupSql,",
                                    "lease.get(), " + REQUEST_ONLY_LOOKUP + ","), True)]),
    # 12 a repeat of a key with another payload is not a conflict (the compare is shared by the
    # live and the tombstone answer)
    ("12-digest-compare-removed", [
        ((STORE_CPP,), replace_once("if (e.payload_digest_hex != payload_hex) {", "if (false) {"),
         True)]),
    # 13 the tombstone window shortened to one day
    ("13-tombstone-window-1-day", [
        ((RET_HPP, RET_CPP), set_const("kTombstoneRetention", "std::chrono::hours{24}"), True),
        ((RET_HPP, RET_CPP), neutralise_assert("kTombstoneRetention"), True)]),
    # 14 the tombstone pass takes the row window (180 days against 30: the tombstone case tells
    # them apart; the gate pins the name too, see 14L)
    ("14-tombstone-pass-uses-the-row-window", [
        ((RET_CPP,), set_field(TOMB, "retention_window", "kRowRetentionMs"), True)]),
    # 15 the step floor scaled to the window
    ("15-big-step-floor-is-the-window", [
        ((RET_CPP,), set_field(REQ, "big_step_floor", "kRowRetentionMs"), True)]),
    # 16 the implausibility bound copied from the window
    ("16-implausibility-bound-is-the-window", [
        ((RET_CPP,), set_field(REQ, "implausibility_bound", "kRowRetentionMs"), True)]),
    # 17 the cascade removed: the attempt rows block the delete (and the probe refuses the store)
    ("17-cascade-removed", [
        ((STORE_CPP,), sub_once(r"\s+ON\s+DELETE\s+CASCADE", ""), True)]),
    # 18 the two passes share one advisory lock key
    ("18-advisory-keys-equal", [
        ((RET_CPP,), copy_field(TOMB, "advisory_lock_key", REQ), True)]),

    # --- the payload pass and the windows ---
    # 21 the payload window shortened to one day: a request that ended a week ago loses its payload
    ("21-payload-window-1-day", [
        ((RET_HPP, RET_CPP), set_const("kPayloadRetention", "std::chrono::hours{24}"), True)]),
    # 22 the state filter removed from the payload expression: a request that has not ended is
    # selected (the database CHECK then refuses the stamp, so the whole pass fails)
    ("22-payload-state-filter-removed", [
        ((STORE_HPP,), edit_sql_const(
            "kPayloadDroppableAtSql",
            lambda s: re.sub(STATE_FILTER_RE, "", s, count=1)), True)]),
    # 23 a request whose payload is already dropped is selected again, for ever
    ("23-payload-already-dropped-reselected", [
        ((STORE_HPP,), edit_sql_const(
            "kPayloadDroppableAtSql",
            lambda s: re.sub(r"\s*AND\s+payload_dropped_at\s+IS\s+NULL\b", "", s, count=1)),
         True)]),
    # 24 the drop also restarts the evidence window (the SET writes updated_at)
    ("24-drop-restarts-the-evidence-window", [
        ((RET_CPP,), payload_set(
            '"variables = \'\'::bytea, payload_dropped_at = now(), updated_at = now()"'), True)]),
    # 25 the drop also empties the caller key
    ("25-drop-empties-the-caller-key", [
        ((RET_CPP,), payload_set(
            '"variables = \'\'::bytea, payload_dropped_at = now(), caller_key = NULL"'), True)]),
    # 26 the CHECK of migration 4 lets any state carry a drop stamp
    ("26-payload-drop-check-accepts-any-state", [
        ((STORE_CPP,), replace_once('"(payload_dropped_at IS NULL OR state IN "',
                                    '"(payload_dropped_at IS NULL OR true OR state IN "'), True)]),
    # 27 the payload pass proceeds without an anchor
    ("27-payload-pass-proceeds-without-an-anchor", [
        ((RET_CPP,), set_field(PAYLOAD, "missing_anchor",
                               lambda old: old.replace("Decline", "Proceed")), True)]),
    # 28 the payload cap removed
    ("28-payload-cap-removed", [
        ((RET_CPP,), set_field(PAYLOAD, "cap_per_pass", "1'000'000'000"), True)]),
    # 29 the payload pass takes the request pass's advisory lock
    ("29-payload-shares-the-request-lock", [
        ((RET_CPP,), copy_field(PAYLOAD, "advisory_lock_key", REQ), True)]),
    # 30 the row and its attempts are deleted at the payload window, not the evidence window
    ("30-evidence-window-is-the-payload-window", [
        ((RET_CPP,), set_field(REQ, "retention_window", "kPayloadRetentionMs"), True)]),
    # 31 a step of the clock is counted under the reason `wipe`
    ("31-decline-reason-step-counted-as-wipe", [
        ((RET_CPP,), sub_once(r"(case audit_retention::Anomaly::Step:\s*return )kReasonStep;",
                              r"\1kReasonWipe;"), True)]),
    # 32 the payload pass counts its result under the request target
    ("32-payload-pass-counted-as-request", [
        ((RET_CPP,), sub_once(r"finish_pass\(kTargetPayload, outcome\);\s*\}\s*int "
                              r"OutboundRequestRetention::run_request_pass",
                              "finish_pass(kTargetRequest, outcome);\n}\n\nint "
                              "OutboundRequestRetention::run_request_pass"), True)]),

    # --- the shared helper's update mode ---
    # 41 update mode builds the DELETE
    ("41-helper-update-mode-builds-the-delete", [
        ((GUARD_CPP,), replace_once('update_mode ? "UPDATE "', 'false ? "UPDATE "'), True)]),
    # 42 update mode drops the LIMIT (the delete keeps it)
    ("42-helper-update-mode-drops-the-limit", [
        ((GUARD_CPP,), drop_literal(
            " < $1::bigint LIMIT $2::integer",
            '(update_mode ? " < $1::bigint AND $2::integer > 0" : '
            '" < $1::bigint LIMIT $2::integer")'), True)]),
    # 43 update mode runs the statement on a pass the anomaly check declined
    ("43-helper-update-mode-runs-on-a-declined-pass", [
        ((GUARD_CPP,), sub_once(r"declined = true;\s*return true;[^\n]*",
                                "declined = true;\n                if (!update_mode)\n"
                                "                    return true;"), True)]),
    # 44 a failed update statement is not an error of the pass
    ("44-helper-update-failure-ignored", [
        ((GUARD_CPP,), replace_once("if (del.status() != PGRES_TUPLES_OK)",
                                    "if (!update_mode && del.status() != PGRES_TUPLES_OK)"), True)]),

    # --- the gauge refresh after a write ---
    # 51 the queued refresh sets the ended-state gauges too (to the 0 the queued read gives them)
    ("51-queued-refresh-sets-the-ended-gauges", [
        ((STORE_CPP,), drop_queued_state_filter, True)]),
    # 52 enqueue refreshes no gauge
    ("52-enqueue-does-not-refresh-the-queued-gauges", [
        ((STORE_CPP,), sub_once(ENQUEUE_REFRESH, r"\1"), True)]),
    # 53 enqueue refreshes every state again (the full count of the whole table per write)
    ("53-enqueue-refreshes-every-state", [
        ((STORE_CPP,), sub_once(ENQUEUE_REFRESH, r"\1refresh_depth_gauges();"), True)]),

    # --- the depth gauges are read once, when the request drain ends ---
    # 54 the request pass reads the gauges after each statement (the whole table is counted each
    # time); killed by the case that reads the gauge straight after a deleting pass
    ("54-request-pass-reads-the-gauges-per-statement", [
        ((RET_CPP,), replace_once("request_rows_deleted_.store(true, std::memory_order_release);",
                                  "store_.refresh_depth_gauges();"), True)]),
    # 55 the end of the drain reads nothing
    ("55-drain-end-reads-no-gauges", [
        ((RET_CPP,), replace_once("        store_.refresh_depth_gauges();", "        (void)0;"), True)]),
    # 56 the end of the drain reads the gauges whether or not a pass deleted rows
    ("56-drain-end-always-reads-the-gauges", [
        ((RET_CPP,), replace_once("if (request_rows_deleted_.exchange(false, std::memory_order_acq_rel))",
                                  "request_rows_deleted_.exchange(false, std::memory_order_acq_rel);\n"
                                  "    if (true)"), True)]),
    # 57 the end of the drain does not clear the mark, so every later drain reads the gauges
    ("57-drain-end-keeps-the-mark", [
        ((RET_CPP,), replace_once("request_rows_deleted_.exchange(false, std::memory_order_acq_rel)",
                                  "request_rows_deleted_.load(std::memory_order_acquire)"), True)]),

    # --- the drain bound, the row lock and the overdue gauge ---
    # 70 the drain ceiling back at 12 statements
    ("70-drain-ceiling-back-to-12", [((RET_HPP, RET_CPP), set_const("kPruneDrainPasses", "12"), True)]),
    # 71 the budget is never spent
    ("71-drain-budget-never-spent", [
        ((RET_HPP,), replace_once("return elapsed >= kPruneDrainBudget;", "return false;"), True)]),
    # 72 the update-mode capped subselect no longer skips a row another transaction holds
    ("72-helper-update-mode-without-skip-locked", [
        ((GUARD_CPP,), drop_literal(" FOR UPDATE SKIP LOCKED"), True)]),
    # 73 the overdue count takes every ended row past the window start (no threshold)
    ("73a-overdue-without-the-threshold", [
        ((STORE_CPP,), replace_once("- $1::bigint AND", "- 0::bigint AND"), True)]),
    # 73b the overdue count takes a row whose variables are already empty
    ("73b-overdue-counts-empty-variables", [
        ((STORE_CPP,), replace_once('"octet_length(variables) > 0"', '"true"'), True)]),
    # 73c the overdue count takes the threshold from the payload window (30 days, not 31)
    ("73c-overdue-threshold-is-the-window", [
        ((RET_HPP,), set_const("kPayloadOverdueAfter", "std::chrono::hours{24 * 30}"), True),
        ((RET_HPP,), neutralise_assert("kPayloadOverdueAfter"), True)]),
    # 73d the overdue gauge is never refreshed
    ("73d-overdue-gauge-not-refreshed", [
        ((STORE_CPP,), replace_once("    refresh_payload_overdue_gauge();\n    refresh_resolution_gauges();\n"
                                    "    const auto counts = count_queue();",
                                    "    refresh_resolution_gauges();\n    const auto counts = count_queue();"),
         True)]),
    # 73e a failed overdue read sets the gauge to 0 (a backlog would read as none)
    ("73e-overdue-gauge-zeroed-on-failure", [
        ((STORE_CPP,), replace_once('failure(res, "overdue payload count failed"));',
                                    'failure(res, "overdue payload count failed"));\n'
                                    "        metrics_->gauge(kPayloadsOverdueMetric).set(0);"), True)]),
    # 73f the resolution gauges are read only when the all-state count answered
    ("73f-resolution-gauges-only-after-the-count", [
        ((STORE_CPP,), replace_once("    refresh_payload_overdue_gauge();\n    refresh_resolution_gauges();\n"
                                    "    const auto counts = count_queue();",
                                    "    refresh_payload_overdue_gauge();\n    const auto counts = count_queue();"),
         True),
        ((STORE_CPP,), replace_once(
            "    metrics_->gauge(kBytesMetric).set(static_cast<double>(counts->queued_bytes));\n}\n\n"
            "void OutboundRequestStore::refresh_payload_overdue_gauge",
            "    metrics_->gauge(kBytesMetric).set(static_cast<double>(counts->queued_bytes));\n"
            "    refresh_resolution_gauges();\n}\n\n"
            "void OutboundRequestStore::refresh_payload_overdue_gauge"), True)]),
]

# Judged by the retention gate on patched text. (name, [(file, patch)]).
LEXICAL_MUTANTS = [
    # 14 again, as text: the gate pins the name of the tombstone window
    ("14L-tombstone-pass-uses-the-row-window", [
        (G.RETENTION_CPP, set_field(TOMB, "retention_window", "kRowRetentionMs"))]),
    # 18 again, as text: the same two keys
    ("18L-advisory-keys-equal", [(G.RETENTION_CPP, copy_field(TOMB, "advisory_lock_key", REQ))]),
    # 19 the prune block outside the job assertion, or without the stop check, or the instance
    # reset after the store
    ("19a-prune-block-without-the-job-assertion", [(G.SERVER_CPP, remove_job_assertion)]),
    ("19b-prune-block-without-the-stop-check", [(G.SERVER_CPP, remove_stop_checks)]),
    ("19c-retention-reset-after-the-request-store", [(G.SERVER_CPP, retention_reset_after_store)]),
    # 19d the drains run in another order (the request is deleted before its payload is dropped)
    ("19d-drains-in-the-wrong-order", [
        (G.SERVER_CPP, swap_calls("run_payload_pass", "run_request_pass"))]),
    ("19e-tombstone-drain-before-the-request-drain", [
        (G.SERVER_CPP, swap_calls("run_request_pass", "run_tombstone_pass"))]),
    # 20 the tombstone lookup in a second statement after the request lookup. The held-transaction
    # case cannot tell one statement from two (no commit can land between them without a hook), so
    # the gate pins the single statement.
    ("20-tombstone-lookup-in-a-second-statement", [
        (G.STORE_CPP, sub_once(r'"UNION\s+ALL\s*"', '""; constexpr const char* kSecondStatement ='))]),
    # 29 again, as text: the payload and the request pass hold one lock key
    ("29L-payload-shares-the-request-lock", [
        (G.RETENTION_CPP, copy_field(PAYLOAD, "advisory_lock_key", REQ))]),
    # 61 the request pass or the tombstone pass turned into an UPDATE by an update_set_sql
    ("61a-request-pass-sets-update-set-sql", [
        (G.RETENTION_CPP, set_field(REQ, "cap_per_pass",
                                    lambda old: old + ",\n        .update_set_sql = kPayloadDropSetSql"))]),
    # 45 the helper's repeat of the age test takes its condition the wrong way round (the delete
    # loses it and an update gains it), or is empty in both modes. The gate pins the initialiser
    # with its operators.
    ("45a-helper-repeat-condition-negated", [
        (G.GUARD_CPP, sub_once(r"(outer_cutoff\s*=\s*)update_mode\b", r"\1!update_mode"))]),
    ("45b-helper-repeat-empty-in-both-modes", [
        (G.GUARD_CPP, sub_once(r"(outer_cutoff\s*=\s*)update_mode\s*\?[^;]*;",
                               r"\1std::string{};"))]),
    # 62 the payload pass without its SET list (its statement would be a DELETE)
    ("62-payload-pass-without-update-set-sql", [
        (G.RETENTION_CPP, sub_once(r",\s*\.update_set_sql\s*=\s*kPayloadDropSetSql", ""))]),
    # 63 the SET list that also writes updated_at (24 as text: the gate pins the text)
    ("63-payload-set-writes-updated-at", [
        (G.RETENTION_CPP, payload_set(
            '"variables = \'\'::bytea, payload_dropped_at = now(), updated_at = now()"'))]),
    # 64 a hand-written write of a payload outside the payload pass
    ("64-handwritten-payload-update", [
        (G.STORE_CPP, lambda t: t + '\nconstexpr const char* kStray = "UPDATE request SET '
                                    'variables = \'\'::bytea WHERE id = $1";\n')]),
    # 65 the payload expression loses its already-dropped test, or the state filter (the gate pins
    # the text; 22 and 23 are the behaviour)
    ("65-payload-expression-text-changed", [
        (G.STORE_HPP, edit_sql_const(
            "kPayloadDroppableAtSql",
            lambda s: re.sub(r"\s*AND\s+payload_dropped_at\s+IS\s+NULL\b", "", s, count=1)))]),
    # 66 migration 3 or migration 4 builds its index from the live constant, so a later change of
    # the constant would change the migration's hash
    ("66a-migration-3-reads-the-live-constant", [
        (G.STORE_CPP, replace_once("const std::string prunable{kFrozenPrunableAtSqlV3};",
                                   "const std::string prunable{kPrunableAtSql};"))]),
    ("66b-migration-4-reads-the-live-constant", [
        (G.STORE_CPP, replace_once("const std::string droppable{kFrozenPayloadDroppableAtSqlV4};",
                                   "const std::string droppable{kPayloadDroppableAtSql};"))]),
    # 67 a frozen copy that has drifted from its constant
    ("67-frozen-copy-drifts-from-the-constant", [
        (G.STORE_CPP, sub_once(
            r"(kFrozenPayloadDroppableAtSqlV4 =[^;]*?AND payload_dropped_at IS NULL )(\"\s*\"THEN)",
            r"\1AND true \2", re.S))]),
    # 68 migration 4 without its CHECK
    ("68-migration-4-without-the-check", [
        (G.STORE_CPP, replace_once('"(payload_dropped_at IS NULL OR state IN "',
                                   '"(state IN "'))]),

    # 19f-h the budget check removed from one drain loop
    ("19f-payload-drain-without-the-budget", [(G.SERVER_CPP, remove_budget_check("payload"))]),
    ("19g-request-drain-without-the-budget", [(G.SERVER_CPP, remove_budget_check("request"))]),
    ("19h-tombstone-drain-without-the-budget", [(G.SERVER_CPP, remove_budget_check("tombstone"))]),
    # 19k-m the break of one drain loop turned from `!=` into `==`; 19n-p its condition removed
    ("19k-payload-drain-breaks-on-equal", [
        (G.SERVER_CPP, break_not_equal_flipped("dropped", "kPayloadDropCapPerPass"))]),
    ("19l-request-drain-breaks-on-equal", [
        (G.SERVER_CPP, break_not_equal_flipped("pruned", "kRowPruneCapPerPass"))]),
    ("19m-tombstone-drain-breaks-on-equal", [
        (G.SERVER_CPP, break_not_equal_flipped("pruned", "kTombstonePruneCapPerPass"))]),
    ("19n-payload-drain-break-condition-removed", [
        (G.SERVER_CPP, break_condition_removed("dropped", "kPayloadDropCapPerPass"))]),
    ("19o-request-drain-break-condition-removed", [
        (G.SERVER_CPP, break_condition_removed("pruned", "kRowPruneCapPerPass"))]),
    ("19p-tombstone-drain-break-condition-removed", [
        (G.SERVER_CPP, break_condition_removed("pruned", "kTombstonePruneCapPerPass"))]),
    # 19r-v one drain loop's header with an operator or the increment changed: three of them make
    # the loop never run, so retention would silently stop
    ("19r-payload-drain-counts-the-wrong-way", [
        (G.SERVER_CPP, drain_header("payload", cmp=">"))]),
    ("19s-payload-drain-joins-its-conditions-with-or", [
        (G.SERVER_CPP, drain_header("payload", join="||"))]),
    ("19t-payload-drain-runs-only-once-stopped", [
        (G.SERVER_CPP, drain_header("payload", bang=""))]),
    ("19u-payload-drain-without-the-increment", [
        (G.SERVER_CPP, drain_header("payload", inc=""))]),
    ("19v-payload-drain-starts-past-the-ceiling", [
        (G.SERVER_CPP, drain_header("payload", start="100000"))]),
    # 19q the request drain does not end with the one gauge read
    ("19q-request-drain-without-the-gauge-read", [
        (G.SERVER_CPP, sub_once(r"outbound_request_retention_\s*->\s*finish_request_drain\s*\(\s*\)\s*;",
                                ""))]),
    # 54L again, as text: the request pass reads the gauges after each statement
    ("54L-request-pass-reads-the-gauges", [
        (G.RETENTION_CPP, replace_once("request_rows_deleted_.store(true, std::memory_order_release);",
                                       "store_.refresh_depth_gauges();"))]),
    # 19i the drain ceiling back at 12 (70 as text)
    ("19i-drain-ceiling-back-to-12", [(G.RETENTION_HPP, set_const("kPruneDrainPasses", "12"))]),
    # 19j the budget test made inert (71 as text)
    ("19j-drain-budget-test-inert", [
        (G.RETENTION_HPP, replace_once("return elapsed >= kPruneDrainBudget;", "return false;"))]),
]


def hashes():
    files = [REPO / SRC / SERVER] + sorted((REPO / SRC).glob("outbound_*"))
    files += sorted((REPO / SRC / "pg").glob("pg_retention_guard.*"))
    files += [REPO / t for t in TESTS]
    files += [REPO / "tests/test_outbound_retention_lexical.py"]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def resolve(name, patches):
    """{file name: [patch functions]} for a build mutant: each patch lands on the one candidate
    file it applies to; a required patch that applies nowhere, or to two files, is an error."""
    plan = {}
    for candidates, fn, required in patches:
        hits = []
        for c in candidates:
            try:
                fn((REPO / SRC / c).read_text(encoding="utf-8"))
                hits.append(c)
            except ValueError as e:
                last = e
        if len(hits) > 1:
            raise ValueError(f"{name}: the patch applies to {len(hits)} files: {hits}")
        if not hits:
            if required:
                raise ValueError(f"{name}: {last}")
            continue
        plan.setdefault(hits[0], []).append(fn)
    return plan


def build_and_run(build, args, work, name, plan, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit", ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    # The window and cap constants are pinned by STATIC_REQUIRE lines, which stop a mutant of a
    # constant at the compile (an ERROR here). Run-time REQUIRE lines make the same case fail at
    # the run instead; the baseline compiles the same copy.
    ret_test = tree / "tests/unit/server/test_outbound_request_retention.cpp"
    ret_test.write_text(re.sub(r"STATIC_REQUIRE\((.*?)\);\n", r"REQUIRE((\1));\n",
                               ret_test.read_text(encoding="utf-8")), encoding="utf-8")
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
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=1800)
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


def lexical_mutant(name, patches):
    """True when the gate is clean on the real tree and reports something new on the patched one."""
    srcs = G.sources(REPO)
    base_findings = G.problems(srcs)
    if base_findings:
        raise RuntimeError(f"{name}: the gate is not clean on the real tree: {base_findings[:2]}")
    patched = dict(srcs)
    for rel, fn in patches:
        patched[rel] = fn(patched[rel])
    return bool([p for p in G.problems(patched) if p not in base_findings])


def check_anchors(selected, lexical):
    """Resolve every patch against the real files, with no build and no database. True when every
    build mutant's anchors are found exactly once and every lexical mutant is killed by the gate."""
    ok = True
    for name, patches in selected:
        try:
            plan = resolve(name, patches)
            print(f"{name}: anchors ok ({', '.join(sorted(plan))})")
        except ValueError as e:
            ok = False
            print(f"{name}: ERROR: {e}")
    for name, patches in lexical:
        try:
            killed = lexical_mutant(name, patches)
            print(f"{name}: " + ("KILLED (retention gate)" if killed else "SURVIVED"))
            ok = ok and killed
        except (RuntimeError, ValueError) as e:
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
    lexical = [m for m in LEXICAL_MUTANTS if args.only in m[0]]
    if args.check_anchors:
        return 0 if check_anchors(selected, lexical) else 1
    if not args.build:
        ap.error("--build is required (except with --check-anchors)")
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    if not selected and not lexical:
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
            for name, patches in selected:
                try:
                    plan = resolve(name, patches)
                    n, f, _ = build_and_run(build, args, work, name, plan, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
            for name, patches in lexical:
                try:
                    killed = lexical_mutant(name, patches)
                    verdict = "KILLED (retention gate)" if killed else "SURVIVED"
                except (RuntimeError, ValueError) as e:
                    killed, verdict = False, f"ERROR: {e}"
                ok = ok and killed
                note(f"{name}: {verdict}")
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
