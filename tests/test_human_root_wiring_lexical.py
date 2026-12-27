#!/usr/bin/env python3
"""Four-eyes P3 static lexical gate: every same-human decision keeps resolving through the mapping.

The account-to-person mapping (account_person_store.hpp) changes who counts as "the same human"
for the submitter check, the excluded-root check and the redemption re-check. Every unit test
builds its own ApprovalManager, whose default resolver compares raw names, so a dropped wiring
line in server.cpp would silently put production back on the pre-P3 rule with every test green.
This gate pins the statements lexically.

Required statements (each is one requirement id below):
  * store-built       server.cpp builds the store on the shared pool with the audit store;
  * built-in-order    it is built after the SCIM store (its migration attaches triggers to that
                      store's tables) and before the approval manager;
  * refuse-boot       a store that did not open sets startup_failed_;
  * resolver-wired    approval_manager_->set_human_root_resolver(account_person_store_.get());
  * member-order      the store member is declared before approval_manager_ (it outlives the
                      manager that points at it);
  * review-status     ApprovalManager::set_review_status decides through review_roots over the
                      manager's resolver;
  * redemption        the redemption re-check calls approval_integrity_fault with the resolver
                      and the held connection;
  * no-raw-compare    approval_manager.cpp defines no raw-name same_human_root;
  * schedule-recheck  the schedule runner asks schedule_redemption_check before it fires an
                      approved ticket;
  * leader-fence-wired server.cpp gives the ScheduleRunner its leader fence seam, on the
                      LeaderElector's epoch and kServerBackgroundLeaderLock (the lock and epoch
                      the outbox claim is fenced on); a dropped seam holds every refused ticket;
  * refusal-fenced    the runner reads that term (leader_fence) BEFORE it reads the approved
                      tickets, and the person-mapping refusal retire is fenced on that captured
                      term (&tick_fence), so a change of leader after the reads fences it out;
  * claim-fenced      an approval-gated fire's outbox claim carries that same term
                      (claim_epoch, from tick_fence) and server.cpp's enqueue seam fences the
                      claim on it (req_in.fence_epoch) rather than on the epoch it reads itself;
  * stop-reset-order  stop() resets the store AFTER approval_manager_ (the borrower of its resolver
                      pointer) and BEFORE audit_store_ and pg_pool_ (which it borrows);
  * cover-resolver    covers_continuation decides its same-human question through review_roots over
                      the manager's resolver, not in SQL alone;
  * page-roots        the approvals page builds ViewerRoots from the manager's resolver;
  * page-no-raw       the approvals page compares no submitter to the session name directly;
  * refusal-preseed   server.cpp pre-seeds every person-mapping refusal series from the ONE array
                      (ApprovalManager::kPersonMappingRefusals), so a new pair is never unseeded
                      and absent() alerting reads 0, not "no series";
  * refusal-counted   the approval manager is given the metrics registry (without it every
                      refusal is counted into nothing);
  * store-metrics     the mapping store is given the metrics registry (its resolver and write
                      counters, pre-seeded by set_metrics, are otherwise never exposed).

Comments are stripped (the scanner of tests/test_policy_dispatch_wiring_lexical.py) and all
whitespace removed before matching. Lexical only: it cannot see a statement in a branch that never
runs. --selftest mutates each requirement in memory and requires the gate to name it alone.

Usage: python3 -I tests/test_human_root_wiring_lexical.py [--selftest]
"""
from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from test_policy_dispatch_wiring_lexical import strip_comments  # noqa: E402

REPO_ROOT = os.path.dirname(HERE)
SRC = os.path.join("server", "core", "src")
SERVER = os.path.join(SRC, "server.cpp")
MANAGER = os.path.join(SRC, "approval_manager.cpp")
PAGE = os.path.join(SRC, "approvals_fragment_routes.cpp")
RUNNER = os.path.join(SRC, "schedule_runner.cpp")
TAG = "test_human_root_wiring_lexical"

BUILD = "account_person_store_=std::make_unique<AccountPersonStore>(*pg_pool_,audit_store_.get());"
SCIM_BUILD = "scim_store_=std::make_unique<ScimStore>(*pg_pool_);"
MANAGER_BUILD = "approval_manager_=std::make_unique<ApprovalManager>(*pg_pool_);"
REFUSE = "if(!account_person_store_->is_open()){"
WIRED = "approval_manager_->set_human_root_resolver(account_person_store_.get());"
STORE_MEMBER = "std::unique_ptr<AccountPersonStore>account_person_store_;"
MANAGER_MEMBER = "std::unique_ptr<ApprovalManager>approval_manager_;"
REVIEW = "review_roots(*human_root_resolver_,nullptr,reviewer,submitted_by,excluded);"
REDEEM = "approval_integrity_fault(a,*human_root_resolver_,held);"
MANAGER_RESET = "approval_manager_.reset();"
STORE_RESET = "account_person_store_.reset();"
AUDIT_RESET = "audit_store_.reset();"
POOL_RESET = "pg_pool_.reset();"
COVER = "review_roots(*human_root_resolver_,nullptr,reviewer,principal,std::vector<std::string>{});"
RAW_DEF = re.compile(r"boolsame_human_root\(")
SCHED = "constautoverdict=d_.approval_manager->schedule_redemption_check(a);"
PAGE_ROOTS = "ViewerRoots viewer_roots(deps.approval_manager->human_root_resolver(),".replace(" ", "")
PAGE_RAW = re.compile(r"\.submitted_by(==|!=)session->username")
PRESEED = ("for(constauto&pair:ApprovalManager::kPersonMappingRefusals)"
           "metrics_.counter(ApprovalManager::kPersonMappingRefusedMetric,"
           '{{"op",std::string(pair.op)},{"reason",std::string(pair.reason)}});')
FENCE_SEAM = ".leader_fence_fn=[this]()->std::optional<yuzu::server::ScheduleRetireFence>{"
FENCE_WINDOW = 400  # the seam's body follows its opener within this many squashed characters
FENCE_EPOCH = "constautoepoch=leader_elector_->epoch();"
FENCE_LOCK = ".lock_name=yuzu::server::kServerBackgroundLeaderLock,.epoch=*epoch"
TICK_FENCE = "constautotick_fence=leader_fence();"
TICKETS_READ = 'autoapproved=d_.approval_manager->query({.status="approved",.submitted_by=s.created_by});'
REFUSAL_FENCED = "&retired,&tick_fence))"
CLAIM_EPOCH = "claim_epoch=tick_fence->epoch;"
CLAIM_PASSED = "enqueue_occurrence(s,plugin,action,a.id,claim_epoch)"
SEAM_FENCE = "conststd::int64_tfence=req_in.fence_epoch.value_or(*epoch);"
SEAM_CLAIM = "claim_and_enqueue(req,yuzu::server::kServerBackgroundLeaderLock,fence);"
MANAGER_METRICS = "approval_manager_->set_metrics(&metrics_);"
STORE_METRICS = "account_person_store_->set_metrics(&metrics_);"


def squash(text: str) -> str:
    return re.sub(r"\s+", "", strip_comments(text))


def check(files: dict[str, str]) -> list[str]:
    server, manager, page = files[SERVER], files[MANAGER], files[PAGE]
    runner = files[RUNNER]
    failures: list[str] = []
    at_build = server.find(BUILD)
    if at_build < 0:
        failures.append("store-built")
    else:
        at_scim = server.find(SCIM_BUILD)
        at_mgr = server.find(MANAGER_BUILD)
        if not (0 <= at_scim < at_build < at_mgr):
            failures.append("built-in-order")
        at_refuse = server.find(REFUSE, at_build)
        if at_refuse < 0 or at_refuse - at_build > 200 or \
                "startup_failed_=true;" not in server[at_refuse:at_refuse + 400]:
            failures.append("refuse-boot")
    if WIRED not in server:
        failures.append("resolver-wired")
    at_member = server.find(STORE_MEMBER)
    if at_member < 0 or not at_member < server.find(MANAGER_MEMBER):
        failures.append("member-order")
    if REVIEW not in manager:
        failures.append("review-status")
    if REDEEM not in manager:
        failures.append("redemption")
    at_mgr_reset = server.find(MANAGER_RESET)
    at_store_reset = server.find(STORE_RESET)
    at_audit_reset = server.find(AUDIT_RESET)
    at_pool_reset = server.find(POOL_RESET)
    if not (0 <= at_mgr_reset < at_store_reset < at_audit_reset and at_store_reset < at_pool_reset):
        failures.append("stop-reset-order")
    if COVER not in manager:
        failures.append("cover-resolver")
    if RAW_DEF.search(manager):
        failures.append("no-raw-compare")
    if SCHED not in runner:
        failures.append("schedule-recheck")
    at_seam = server.find(FENCE_SEAM)
    seam_window = server[at_seam:at_seam + FENCE_WINDOW] if at_seam >= 0 else ""
    if FENCE_EPOCH not in seam_window or FENCE_LOCK not in seam_window:
        failures.append("leader-fence-wired")
    at_tick_fence = runner.find(TICK_FENCE)
    at_tickets = runner.find(TICKETS_READ)
    if not (0 <= at_tick_fence < at_tickets) or REFUSAL_FENCED not in runner:
        failures.append("refusal-fenced")
    if CLAIM_EPOCH not in runner or CLAIM_PASSED not in runner or SEAM_FENCE not in server \
            or SEAM_CLAIM not in server:
        failures.append("claim-fenced")
    if PAGE_ROOTS not in page:
        failures.append("page-roots")
    if PAGE_RAW.search(page):
        failures.append("page-no-raw")
    if PRESEED not in server:
        failures.append("refusal-preseed")
    if MANAGER_METRICS not in server:
        failures.append("refusal-counted")
    if STORE_METRICS not in server:
        failures.append("store-metrics")
    return failures


# (file, token, replacement): applied once in memory.
MUTATIONS = {
    "store-built": (SERVER, BUILD, "noop();"),
    "built-in-order": (SERVER, SCIM_BUILD, "noop();"),
    "refuse-boot": (SERVER, REFUSE, "if(false){"),
    "resolver-wired": (SERVER, WIRED, "noop();"),
    "member-order": (SERVER, STORE_MEMBER, ""),
    "review-status": (MANAGER, REVIEW, "review_roots(raw,nullptr,reviewer,submitted_by,excluded);"),
    "redemption": (MANAGER, REDEEM, "approval_integrity_fault(a,raw,held);"),
    "no-raw-compare": (MANAGER, "namespace{", "namespace{boolsame_human_root(int);"),
    "stop-reset-order": (SERVER, STORE_RESET, "noop();"),
    "cover-resolver": (MANAGER, COVER, "review_roots(raw,nullptr,reviewer,principal,{});"),
    "schedule-recheck": (RUNNER, SCHED, "constautoverdict=noop(a);"),
    "leader-fence-wired": (SERVER, FENCE_LOCK, ".lock_name=\"other\",.epoch=*epoch"),
    "refusal-fenced": (RUNNER, REFUSAL_FENCED, "&retired,nullptr))"),
    "claim-fenced": (RUNNER, CLAIM_PASSED, "enqueue_occurrence(s,plugin,action,a.id,std::nullopt)"),
    "page-roots": (PAGE, PAGE_ROOTS, "ViewerRootsviewer_roots(raw,"),
    "page-no-raw": (PAGE, "namespace{", "namespace{boolf(){returna.submitted_by==session->username;}"),
    "refusal-preseed": (SERVER, "ApprovalManager::kPersonMappingRefusals)",
                        "ApprovalManager::kPersonMappingRefusalsX)"),
    "refusal-counted": (SERVER, MANAGER_METRICS, "noop();"),
    "store-metrics": (SERVER, STORE_METRICS, "noop();"),
}


def mutate(files: dict[str, str], rid: str) -> dict[str, str]:
    path, token, repl = MUTATIONS[rid]
    assert token in files[path], rid
    out = dict(files)
    out[path] = files[path].replace(token, repl, 1)
    return out


def main() -> int:
    files = {}
    for path in (SERVER, MANAGER, PAGE, RUNNER):
        with open(os.path.join(REPO_ROOT, path), encoding="utf-8") as f:
            files[path] = squash(f.read())
    failures = check(files)
    if failures:
        for rid in failures:
            print(f"{TAG}: FAIL {rid}: the four-eyes P3 human-root wiring is gone "
                  f"(see this file's docstring)", file=sys.stderr)
        return 1
    if "--selftest" in sys.argv[1:]:
        for rid in MUTATIONS:
            named = check(mutate(files, rid))
            if named != [rid]:
                print(f"{TAG}: SELFTEST FAIL {rid}: mutation named {named}", file=sys.stderr)
                return 1
        print(f"{TAG}: selftest OK ({len(MUTATIONS)} mutations, each named)")
        return 0
    print(f"{TAG}: OK ({len(MUTATIONS)} requirements)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
