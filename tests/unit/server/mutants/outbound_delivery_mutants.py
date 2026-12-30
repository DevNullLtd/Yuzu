#!/usr/bin/env python3
"""Mutation suite for the outbound sender's delivery handling (PR 1.7): the retry delay, the pacer,
the result table, the one-in-flight claim, the reference in the settle, the owed-audit list and the
audit reconciler.

Each mutant is one text patch applied to a COPY of the server sources in a fresh temporary
directory. The sources under test and the test files named below are compiled with the compile
commands of an existing build directory, the runner's own main, and linked against that build's
libraries; only those objects come from the copy. The real files are only ever read: their SHA-256
is checked before and after. The wiring mutants (the worker pool's join and the reconciler's thread
in server.cpp) are judged by the seam gate's checks 16 and 17 on the patched text, not by a build.

  * The unmodified copy (baseline) must pass, run at least one case and skip none.
  * A mutant is KILLED when the build succeeds, the run reports the baseline's case count and at
    least one case fails. A build failure, a timeout, a crash or a patch whose anchor is not found
    exactly once is an ERROR, never a kill.

The store cases need Postgres: YUZU_TEST_POSTGRES_DSN must be set
(docs/postgres-store-playbook.md step 7).

A mutant "the reconciler sends" is not made: the reconciler has no transport and its store seam has
two functions (list and clear a flag), so there is nothing to patch; the case "it can only list and
clear a flag" pins that the seam has nothing else.

Not a meson test: it is run by hand, one C++ build at a time:
  nice -n 19 python3 <this file> --build DIR --report FILE

usage: outbound_delivery_mutants.py --build DIR [--only SUBSTR] [--jobs N] [--report FILE]
--build is a configured and built meson directory whose source tree is at the commit under test.
Exit 0 only when the baseline passes and every selected mutant is killed.
"""
import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
SRC = "server/core/src"
SOURCES = tuple(f"{SRC}/{n}.cpp" for n in (
    "outbound_request", "outbound_request_store", "outbound_sender", "outbound_backoff",
    "outbound_send_pacer", "outbound_audit_reconciler", "outbound_connection_store", "auth"))
TESTS = ("tests/unit/test_runner_main.cpp",) + tuple(f"tests/unit/server/{n}.cpp" for n in (
    "test_outbound_sender", "test_outbound_request_store_claim", "test_outbound_backoff",
    "test_outbound_send_pacer", "test_outbound_audit_reconciler", "test_outbound_connection_store",
    "test_rbac_account_lifecycle_guard"))

# name, file, [(old, new)]
MUTANTS = [
    # --- one request in flight per connection (the claim) ---
    ("01-one-in-flight-check-removed", "outbound_request_store.cpp", [
        ('"AND NOT EXISTS (SELECT 1 FROM outbound_request_store.request s WHERE "\n            "s.connection_id = r.connection_id AND s.state = \'sending\') "',
         '""')]),
    ("02-check-ignores-expired-sending-rows", "outbound_request_store.cpp", [
        ("s.connection_id = r.connection_id AND s.state = 'sending')",
         "s.connection_id = r.connection_id AND s.state = 'sending' AND s.claim_expires_at > now())")]),
    ("03-claim-lock-removed", "outbound_request_store.cpp", [
        ("SELECT pg_advisory_xact_lock(hashtextextended('outbound_request_store:claim', 0))",
         "SELECT 1")]),
    ("04-claim-lock-is-the-enqueue-lock", "outbound_request_store.cpp", [
        ("hashtextextended('outbound_request_store:claim', 0)",
         "hashtextextended('outbound_request_store:enqueue', 0)")]),
    # --- the retry delay ---
    ("05-retry-after-used-as-a-ceiling", "outbound_backoff.cpp", [
        ("out.seconds = std::max(out.seconds, retry_after->delay);",
         "out.seconds = std::min(out.seconds, retry_after->delay);")]),
    ("06-jitter-cap-removed", "outbound_backoff.cpp", [
        ("std::clamp<std::int64_t>(drawn, 1, ceiling)", "std::max<std::int64_t>(drawn, 1)")]),
    ("07-minimum-one-second-removed", "outbound_backoff.cpp", [
        ("std::clamp<std::int64_t>(drawn, 1, ceiling)", "std::clamp<std::int64_t>(drawn, 0, ceiling)")]),
    ("08-backoff-cap-removed", "outbound_backoff.cpp", [
        ("return std::chrono::seconds{std::min<std::int64_t>(raw, kBackoffCap.count())};",
         "return std::chrono::seconds{raw};")]),
    ("09-beyond-horizon-branch-removed", "outbound_backoff.cpp", [
        ("return expired || (retry_after && retry_after->beyond_horizon);", "return expired;")]),
    ("10-expiry-check-removed", "outbound_backoff.cpp", [
        ("return expired || (retry_after && retry_after->beyond_horizon);",
         "return retry_after && retry_after->beyond_horizon;")]),
    ("11-expiry-never-computed", "outbound_sender.cpp", [
        ("in.expired = ctx.now >= ctx.expires_at;", "in.expired = false;")]),
    # --- the result table ---
    ("12-401-maps-to-dead", "outbound_sender.cpp", [
        ("set(RequestState::RetryWait, reason::kAuthFailed, reason::kAuthFailed);",
         "set(RequestState::Dead, reason::kAuthFailed, reason::kAuthFailed);")]),
    ("13-effect-assumed-maps-to-needs-resolution", "outbound_sender.cpp", [
        ("set(RequestState::Delivered, reason::kDeliveredReferenceUnknown,",
         "set(RequestState::NeedsResolution, reason::kDeliveredReferenceUnknown,")]),
    ("14-ambiguous-maps-to-retry-wait", "outbound_sender.cpp", [
        ('set(RequestState::NeedsResolution, attempt_result::kAmbiguous, reason::kAmbiguousSend);',
         'set(RequestState::RetryWait, attempt_result::kAmbiguous, reason::kAmbiguousSend);')]),
    ("15-throttle-end-forgets-the-group-hold", "outbound_sender.cpp", [
        ("reason::kThrottleBeyondHorizon);\n            out.group_hold = std::min(d.seconds, kRetryAfterHorizonCap);",
         "reason::kThrottleBeyondHorizon);\n            out.group_hold = std::chrono::seconds{0};")]),
    ("16-reference-bound-removed", "outbound_sender.cpp", [
        ("in.reference->size() <= kMaxExternalRefBytes)", "true)")]),
    ("17-pacer-hold-not-applied", "outbound_sender.cpp", [
        ("if (mapped.pacer_hold > std::chrono::seconds{0})", "if (false)")]),
    ("18-stale-settle-counts-a-retry", "outbound_sender.cpp", [
        ("if (settle_with(spec))\n            count_settled(spec);",
         "settle_with(spec);\n        count_settled(spec);")]),
    ("19-reference-written-to-the-audit-row", "outbound_sender.cpp", [
        ('(spec.external_ref ? " has_ref=true" : " has_ref=false") +',
         '(spec.external_ref ? " has_ref=true ref=" + *spec.external_ref : std::string{" has_ref=false"}) +')]),
    ("20-paced-release-has-no-delay", "outbound_sender.cpp", [
        ("void give_back_waiting(std::chrono::milliseconds wait) {\n        if (looking()) { // never reached by a look: its twins above branch first\n            look_defer(look_wait(wait));\n            return;\n        }\n        const auto f = fence();\n        if (!f) {\n            spdlog::warn(\"outbound_sender: request {}: no leadership to release the claim\",\n                         rec_.id);\n            return;\n        }\n        const ReleaseSpec spec = held_release(\n            std::string{reason::kPaced},\n            std::max(std::chrono::seconds{1}, std::chrono::ceil<std::chrono::seconds>(wait)));",
         "void give_back_waiting(std::chrono::milliseconds wait) {\n        if (looking()) { // never reached by a look: its twins above branch first\n            look_defer(look_wait(wait));\n            return;\n        }\n        const auto f = fence();\n        if (!f) {\n            spdlog::warn(\"outbound_sender: request {}: no leadership to release the claim\",\n                         rec_.id);\n            return;\n        }\n        const ReleaseSpec spec = held_release(\n            std::string{reason::kPaced},\n            std::chrono::seconds{0});\n        static_cast<void>(wait);")]),
    ("21-minimum-interval-ignored", "outbound_sender.cpp", [
        ("pacer_(deps_.min_send_interval)", "pacer_(std::chrono::milliseconds{0})")]),
    # --- the pacer ---
    ("22-pacer-hold-is-a-no-op", "outbound_send_pacer.cpp", [
        ("found->second.hold_until = std::max(found->second.hold_until, now + duration);",
         "found->second.hold_until = found->second.hold_until;")]),
    ("23-pacer-hold-can-shorten", "outbound_send_pacer.cpp", [
        ("found->second.hold_until = std::max(found->second.hold_until, now + duration);",
         "found->second.hold_until = now + duration;")]),
    ("24-pacer-unbounded", "outbound_send_pacer.cpp", [
        ("    if (entries_.size() < kMaxConnections)\n        return true;", "    return true;")]),
    # --- the store: the reference, the owed list ---
    ("25-settle-does-not-store-the-reference", "outbound_request_store.cpp", [
        ('"external_ref = COALESCE($7::text, external_ref), "', '"external_ref = external_ref, "')]),
    ("26-reference-on-any-state-accepted", "outbound_request_store.cpp", [
        ("if (spec.external_ref && (spec.to != RequestState::Delivered || spec.external_ref->empty() ||\n                              spec.external_ref->size() > kMaxExternalRefBytes))",
         "if (false)")]),
    ("27-owed-list-includes-sending-rows", "outbound_request_store.cpp", [
        ('"state <> \'sending\' AND "', '""')]),
    ("28-owed-list-ignores-min-age", "outbound_request_store.cpp", [
        ('"updated_at <= now() - make_interval(secs => $2::double precision) ORDER BY updated_at, "',
         '"$2::double precision >= 0 ORDER BY updated_at, "')]),
    ("29-owed-list-newest-first", "outbound_request_store.cpp", [
        ('ORDER BY updated_at, "\n        "id LIMIT $1::bigint"', 'ORDER BY updated_at DESC, "\n        "id LIMIT $1::bigint"')]),
    # --- the reconciler ---
    ("30-reconciler-clears-the-flag-before-the-audit-write", "outbound_audit_reconciler.cpp", [
        ("            bool stored = false;\n            try {",
         "            (void)(submit ? deps_.backend.mark_submit_audit_written(request.id)\n                          : deps_.backend.mark_audit_written(request.id, request.attempt_no, request.outcome_reason.value_or(\"x\")));\n            bool stored = false;\n            try {")]),
    ("31-reconciler-clears-the-flag-when-the-audit-failed", "outbound_audit_reconciler.cpp", [
        ("            if (!stored) {", "            if (false) {")]),
    ("32-reconciler-does-not-stop-at-a-failure", "outbound_audit_reconciler.cpp", [
        ('the pass stops");\n                return false;', 'the pass stops");\n                return true;')]),
    ("33-reconciler-drops-the-reconciled-mark", "outbound_audit_reconciler.cpp", [
        ('probe_audit_suffix(*r.outcome_reason) + " reconciled=true";',
         'probe_audit_suffix(*r.outcome_reason);')]),
    ("34-reconciler-writes-a-request-with-an-empty-reason", "outbound_audit_reconciler.cpp", [
        ("if (!r.outcome_reason || r.outcome_reason->empty())", "if (!r.outcome_reason)")]),
    ("35-reconciler-ignores-the-leader-gate", "outbound_audit_reconciler.cpp", [
        ("if (!deps_.backend.open() || !deps_.leader_ok || !deps_.leader_ok())",
         "if (!deps_.backend.open())")]),
    ("36-reconciler-writes-the-reference", "outbound_audit_reconciler.cpp", [
        ('(r.external_ref ? " has_ref=true" : " has_ref=false")',
         '(r.external_ref ? " has_ref=true ref=" + *r.external_ref : std::string{" has_ref=false"})')]),
    ("42-release-replaces-the-reason-of-an-owed-row", "outbound_request_store.cpp", [
        ('"r.audit_owed AND $3 = \'retry_wait\' THEN r.outcome_reason ELSE $4 END, "',
         '"false THEN r.outcome_reason ELSE $4 END, "')]),
    ("43-reclaim-replaces-the-reason-of-an-owed-row", "outbound_request_store.cpp", [
        ('" THEN \'claim_lost_after_intent\' WHEN r.audit_owed THEN r.outcome_reason ELSE "\n            "\'claim_lost_before_intent\' END, next_attempt_at',
         '" THEN \'claim_lost_after_intent\' ELSE \'claim_lost_before_intent\' END, "\n            "next_attempt_at')]),
    ("44-expiry-replaces-the-reason-of-an-owed-row", "outbound_request_store.cpp", [
        ('"outcome_reason = CASE WHEN audit_owed AND outcome_reason IS NOT NULL THEN outcome_reason "\n        "ELSE \'expired_unsent\' END, updated_at = now() WHERE id IN ("',
         '"outcome_reason = \'expired_unsent\', updated_at = now() WHERE id IN ("')]),
    ("45-reconciler-never-writes-the-submit-row", "outbound_audit_reconciler.cpp", [
        ("if (request.submit_audit_owed && !write_one(", "if (false && !write_one(")]),
    # --- the claim leaves out the connections it is told to ---
    ("46-exclusion-predicate-always-true", "outbound_request_store.cpp", [
        ('AND r.connection_id <> ALL($2::bigint[]) "',
         'AND (r.connection_id <> ALL($2::bigint[]) OR true) "')]),
    ("47-exclusion-selects-the-excluded", "outbound_request_store.cpp", [
        ("<> ALL($2::bigint[])", "= ANY($2::bigint[])")]),
    ("48-exclusion-any-instead-of-all", "outbound_request_store.cpp", [
        ("<> ALL($2::bigint[])", "<> ANY($2::bigint[])")]),
    ("49-exclusion-set-not-bound", "outbound_request_store.cpp", [
        ("std::vector<std::string>{std::to_string(ttl.count()), excluded_array}",
         'std::vector<std::string>{std::to_string(ttl.count()), std::string{"{}"}}')]),
    ("50-exclusion-set-truncated-to-one", "outbound_request_store.cpp", [
        ("        return std::unexpected(Error::BadTtl);\n    std::vector<std::string> excluded_text;\n"
         "    excluded_text.reserve(excluded_connections.size());\n"
         "    for (const std::int64_t id : excluded_connections)\n",
         "        return std::unexpected(Error::BadTtl);\n    std::vector<std::string> excluded_text;\n"
         "    excluded_text.reserve(excluded_connections.size());\n"
         "    for (const std::int64_t id : excluded_connections.first(std::min<std::size_t>("
         "excluded_connections.size(), 1)))\n")]),
    # --- the quota group: the hold, the admission and the budget ---
    ("51-throttle-hold-not-applied-to-the-group", "outbound_sender.cpp", [
        ("if (mapped.throttled && mapped.group_hold > std::chrono::seconds{0}) {", "if (false) {")]),
    ("52-throttle-wait-forgets-the-group-hold", "outbound_sender.cpp", [
        ("out.group_hold = d.seconds;", "out.group_hold = std::chrono::seconds{0};")]),
    ("53-quota-wait-ignored", "outbound_sender.cpp", [
        ("if (!admission.admitted()) {", "if (false) {")]),
    ("54-ticket-not-marked-sent", "outbound_sender.cpp", [
        ("        // in apply_holds.\n        if (ticket_)\n            quota_.mark_sent(*ticket_);\n",
         "        // in apply_holds.\n")]),
    ("55-reset-header-not-a-delay", "outbound_sender.cpp", [
        ("if (read || outcome != ContractOutcome::Throttled || !reading || !reading->reset_in)\n"
         "        return read;", "return read;")]),
    ("56-deferral-reason-always-learning", "outbound_sender.cpp", [
        ('{{"reason", std::string{quota_why_name(why)}}}', '{{"reason", "learning"}}')]),
    ("57-unreadable-budget-counted-as-none", "outbound_sender.cpp", [
        ('out.result = "unreadable";', 'out.result = "none";')]),
    ("58-group-key-is-the-connection", "outbound_sender.cpp", [
        ("quota_group_ = quota_group_key(snapshot.spec, rec_.connection_id);",
         'quota_group_ = "c:" + std::to_string(rec_.connection_id);')]),
    ("59-budget-scope-always-group", "outbound_sender.cpp", [
        ("declared && declared->scope == ThrottleScope::Definition",
         "declared && false")]),
    ("60-undeclared-pack-budgeted", "outbound_sender.cpp", [
        ("quota_.admit(quota_group_, quota_scope, declared.has_value(), now());",
         "quota_.admit(quota_group_, quota_scope, true, now());")]),
    ("61-unreadable-budget-header-lifts-the-budget", "outbound_sender.cpp", [
        ('if (observed->result != "unreadable")\n                        quota_.observe',
         'if (true)\n                        quota_.observe')]),
    # --- the claim leaves out the connections of a held quota group ---
    ("62-held-connections-not-left-out-of-the-claim", "outbound_sender.cpp", [
        ("deps_.backend.claim_next(*f, kClaimTtl, excluded)",
         "deps_.backend.claim_next(*f, kClaimTtl, {})")]),
    ("63-connection-group-not-noted", "outbound_sender.cpp", [
        ("        groups_.note(rec_.connection_id, quota_group_);\n", "")]),
    ("64-held-group-not-read-by-the-exclusion", "outbound_sender.cpp", [
        ("if (quota.held(group, now))", "if (false)")]),
    ("65-group-table-unbounded", "outbound_sender.cpp", [
        ("    if (group_of_.size() < kMaxConnections)\n        group_of_.emplace",
         "    if (true)\n        group_of_.emplace")]),
    ("66-reset-beyond-horizon-not-ended", "outbound_sender.cpp", [
        ("return RetryAfter{*reading->reset_in, horizon, *reading->reset_in > horizon};",
         "return RetryAfter{*reading->reset_in, horizon, false};")]),
]
# name, file, old, new, check (16 or 17 of tests/test_outbound_seam_lexical.py)
WIRING_MUTANTS = [
    ("37-extra-workers-not-joined", "outbound_sender.cpp",
     "    ~WorkerGroup() { join_all(); }", "    ~WorkerGroup() {}", "check17"),
    ("38-worker-group-join-removed", "outbound_sender.cpp",
     "            if (t.joinable())\n                t.join();", "            ;", "check17"),
    ("39-reconcile-thread-not-joined", "server.cpp",
     "        if (outbound_reconcile_thread_.joinable())\n            outbound_reconcile_thread_.join();\n",
     "", "check16"),
    ("40-reconcile-thread-joined-after-the-stores", "server.cpp",
     "        if (outbound_reconcile_thread_.joinable())\n            outbound_reconcile_thread_.join();\n        if (outbound_sender_thread_.joinable())\n            outbound_sender_thread_.join();\n        outbound_sender_.reset();",
     "        if (outbound_sender_thread_.joinable())\n            outbound_sender_thread_.join();\n        outbound_sender_.reset();\n        if (outbound_reconcile_thread_.joinable())\n            outbound_reconcile_thread_.join();",
     "check16"),
    ("41-reconcile-thread-started-without-the-recheck", "server.cpp",
     "if (outbound_reconciler_ && !teardown_complete_ &&\n                !stop_requested_.load(std::memory_order_acquire)) {",
     "if (outbound_reconciler_) {", "check16"),
]


def hashes():
    files = [REPO / SRC / "server.cpp", REPO / SRC / "auth.cpp"]
    files += sorted((REPO / SRC).glob("outbound_*"))
    files += [REPO / t for t in TESTS]
    return {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def patch(text, patches, name):
    for old, new in patches:
        if text.count(old) != 1:
            raise ValueError(f"{name}: anchor found {text.count(old)} times: {old[:60]!r}")
        text = text.replace(old, new)
    return text


class Build:
    """The compile and link commands of an existing build directory, retargeted to a copy."""

    def __init__(self, build):
        self.dir = build.resolve()
        db = json.loads((self.dir / "compile_commands.json").read_text())
        root = None
        self.commands = {}
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.name == "server.cpp" and path.parent.name == "src":
                root = path.parents[3]
        if root is None:
            raise RuntimeError("server.cpp is not in compile_commands.json")
        self.root = root
        for entry in db:
            path = Path(os.path.normpath(os.path.join(entry["directory"], entry["file"])))
            if path.is_relative_to(root):
                self.commands.setdefault(path.relative_to(root).as_posix(), entry)
        lines = (self.dir / "build.ninja").read_text().split("\n")
        start = next(i for i, ln in enumerate(lines) if ln.startswith("build tests/yuzu_server_tests:"))
        args = next(ln for ln in lines[start + 1:] if ln.lstrip().startswith("LINK_ARGS"))
        self.link_args = shlex.split(args.split("=", 1)[1])

    def compile(self, rel, tree, out):
        entry = self.commands[rel]
        args = shlex.split(entry["command"])
        if Path(args[0]).name == "ccache":
            args = args[1:]
        cmd, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in ("-o", "-MF", "-MQ", "-MT"):
                skip = True
            elif a in ("-c", "-MD", "-MMD", entry["file"]):
                continue
            else:
                # include paths of the copied directories point at the copy
                for d in (SRC, "tests/unit"):
                    a = re.sub(rf"^(-I|-iquote|-isystem)?(\.\./)+{d}(?=$|/)",
                               lambda m: (m.group(1) or "") + str(tree / d), a)
                cmd.append(a)
        cmd += ["-g0", "-c", str(tree / rel), "-o", str(out)]
        done = subprocess.run(cmd, cwd=entry["directory"], capture_output=True, text=True,
                              timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"compile of {rel} failed:\n{done.stderr[:3000]}")

    def link(self, objects, out):
        cmd = ["c++", "-o", str(out), *map(str, objects), *self.link_args]
        done = subprocess.run(cmd, cwd=self.dir, capture_output=True, text=True, timeout=1800)
        if done.returncode != 0:
            raise RuntimeError(f"link failed:\n{done.stderr[:3000]}")


def build_and_run(build, args, work, name, target, patches, cache):
    """(case count, failed count, skipped count) of the patched copy; raises otherwise. `cache`
    holds the baseline objects, reused for every unit the patch cannot reach."""
    tree = work / name
    shutil.copytree(REPO / SRC, tree / SRC)
    shutil.copytree(REPO / "tests/unit", tree / "tests/unit",
                    ignore=shutil.ignore_patterns("*.cpp"))
    for rel in TESTS:
        shutil.copy(REPO / rel, tree / rel)
    if target:
        path = tree / SRC / target
        path.write_text(patch(path.read_text(), patches, name))
    objects, todo = [], []
    for rel in SOURCES + TESTS:
        reuse = rel in cache and (target is None or (target.endswith(".cpp")
                                                     and Path(rel).name != target))
        out = cache[rel] if reuse else tree / (Path(rel).stem + ".o")
        objects.append(out)
        if not reuse:
            todo.append((rel, out))
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for f in [pool.submit(build.compile, rel, tree, out) for rel, out in todo]:
            f.result()
    if target is None:
        cache.update(dict(zip(SOURCES + TESTS, objects)))
    exe = tree / "t"
    build.link(objects, exe)
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=900)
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


def wiring_mutant(name, target, old, new, check):
    """True when the named seam check passes on the real file and fails on the patched one."""
    spec = importlib.util.spec_from_file_location("gate", REPO / "tests/test_outbound_seam_lexical.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    text = (REPO / SRC / target).read_text(encoding="utf-8")
    fn = getattr(gate, check)
    return not fn(text) and bool(fn(patch(text, [(old, new)], name)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", required=True, type=Path)
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--report")
    args = ap.parse_args()
    if not os.environ.get("YUZU_TEST_POSTGRES_DSN"):
        print("YUZU_TEST_POSTGRES_DSN is not set: the store mutants would survive by skipping")
        return 2
    before = hashes()
    selected = [m for m in MUTANTS if args.only in m[0]]
    wiring = [m for m in WIRING_MUTANTS if args.only in m[0]]
    if not selected and not wiring:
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
        cases, failed, skipped = build_and_run(build, args, work, "baseline", None, [], cache)
        note(f"baseline: {cases} cases, {failed} failed, {skipped} skipped")
        if failed or skipped or not cases:
            ok = False
        else:
            for name, target, patches in selected:
                try:
                    n, f, _ = build_and_run(build, args, work, name, target, patches, cache)
                    verdict = (f"KILLED (run, {f} cases failed)" if n == cases and f
                               else f"SURVIVED ({n} cases, {f} failed)")
                except (RuntimeError, ValueError, subprocess.TimeoutExpired) as e:
                    verdict = f"ERROR: {e}"
                ok = ok and verdict.startswith("KILLED")
                note(f"{name}: {verdict}")
                shutil.rmtree(work / name, ignore_errors=True)
            for name, target, old, new, check in wiring:
                killed = wiring_mutant(name, target, old, new, check)
                ok = ok and killed
                note(f"{name}: {'KILLED (seam gate ' + check + ')' if killed else 'SURVIVED'}")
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
