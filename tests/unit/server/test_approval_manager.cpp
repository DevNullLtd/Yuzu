/**
 * test_approval_manager.cpp — Unit tests for ApprovalManager
 *
 * Covers: submit, query by status/submitted_by, pending_count, approve,
 *         reject, self-approval prevention, double-review prevention,
 *         approve nonexistent.
 */

#include <algorithm>
#include <array>
#include "approval_continuation.hpp"
#include "approval_manager.hpp"
#include "approval_model.hpp"
#include "mcp_approval_error.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "pg/pg_raii.hpp"
#include "pg_error_class.hpp"
#include "reserved_definition_id.hpp"
#include "test_approval_manager_pg_helper.hpp"
#include "../test_helpers.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>

#include <atomic>
#include <cctype>
#include <cstdlib>
#include <chrono>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace yuzu::server;

// ── Lifecycle ──────────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: construction migrates and opens the store",
          "[pg][approval_manager][db]") {
    // The fixture's own constructor already REQUIREs is_open() — this test
    // exists so a construction failure surfaces here by name rather than as
    // an opaque fixture assertion inside the first unrelated test that
    // happens to run.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    REQUIRE(mgr_bundle->is_open());
}

// ── Submit ─────────────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: submit creates pending approval", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result =
        mgr.submit("def-001", "operator1", "ostype = 'windows'", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());
    CHECK(!result->empty());
}

TEST_CASE("ApprovalManager: submitted approval has pending status", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result =
        mgr.submit("def-001", "operator1", "ostype = 'windows'", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());

    // Verify via query
    ApprovalQuery q;
    q.status = "pending";
    auto pending = mgr.query(q);
    REQUIRE(pending.size() == 1);
    CHECK(pending[0].id == *result);
    CHECK(pending[0].definition_id == "def-001");
    CHECK(pending[0].submitted_by == "operator1");
    CHECK(pending[0].status == "pending");
    CHECK(pending[0].scope_expression == "ostype = 'windows'");
    CHECK(pending[0].reviewed_by.empty());
}

TEST_CASE("ApprovalManager: submit multiple approvals", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    mgr.submit("def-001", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-002", "operator2", "scope-2", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-003", "operator1", "scope-3", "", ApprovalOrigin::kInstruction);

    auto all = mgr.query();
    REQUIRE(all.size() == 3);
}

// ── Query by Status ────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: query by status — pending", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    mgr.submit("def-1", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-2", "operator1", "scope-2", "", ApprovalOrigin::kInstruction);
    auto r3 = mgr.submit("def-3", "operator1", "scope-3", "", ApprovalOrigin::kInstruction);
    REQUIRE(r3.has_value());
    mgr.approve(*r3, "admin1", "approved");

    ApprovalQuery q;
    q.status = "pending";
    auto pending = mgr.query(q);
    REQUIRE(pending.size() == 2);
}

TEST_CASE("ApprovalManager: query by status — approved", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto r1 = mgr.submit("def-1", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-2", "operator1", "scope-2", "", ApprovalOrigin::kInstruction);
    REQUIRE(r1.has_value());
    mgr.approve(*r1, "admin1", "looks good");

    ApprovalQuery q;
    q.status = "approved";
    auto approved = mgr.query(q);
    REQUIRE(approved.size() == 1);
    CHECK(approved[0].definition_id == "def-1");
}

TEST_CASE("ApprovalManager: query empty returns empty", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    ApprovalQuery q;
    q.status = "pending";
    auto results = mgr.query(q);
    CHECK(results.empty());
}

// ── Query by submitted_by ──────────────────────────────────────────────────

TEST_CASE("ApprovalManager: query by submitted_by", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    mgr.submit("def-1", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-2", "operator2", "scope-2", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-3", "operator1", "scope-3", "", ApprovalOrigin::kInstruction);

    ApprovalQuery q;
    q.submitted_by = "operator1";
    auto results = mgr.query(q);
    REQUIRE(results.size() == 2);
}

// ── Pending Count ──────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: pending_count starts at zero", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    CHECK(mgr.pending_count() == 0);
}

TEST_CASE("ApprovalManager: pending_count increments and decrements", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    mgr.submit("def-1", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-2", "operator1", "scope-2", "", ApprovalOrigin::kInstruction);
    mgr.submit("def-3", "operator1", "scope-3", "", ApprovalOrigin::kInstruction);
    CHECK(mgr.pending_count() == 3);

    // Approve one
    ApprovalQuery q;
    q.status = "pending";
    auto pending = mgr.query(q);
    REQUIRE(!pending.empty());
    mgr.approve(pending[0].id, "admin1", "ok");
    CHECK(mgr.pending_count() == 2);
}

// ── Approve ────────────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: approve sets status, reviewer, timestamp", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());

    auto approve_result = mgr.approve(*result, "admin_user", "Approved for deployment");
    REQUIRE(approve_result.has_value());

    ApprovalQuery q;
    q.status = "approved";
    auto approved = mgr.query(q);
    REQUIRE(approved.size() == 1);
    CHECK(approved[0].status == "approved");
    CHECK(approved[0].reviewed_by == "admin_user");
    CHECK(approved[0].reviewed_at > 0);
    CHECK(approved[0].review_comment == "Approved for deployment");
}

TEST_CASE("ApprovalManager: approve with empty comment", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());

    auto approve_result = mgr.approve(*result, "admin_user", "");
    REQUIRE(approve_result.has_value());
}

TEST_CASE("ApprovalManager: the review comment cap counts bytes and leaves the row pending",
          "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("def-cap", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(id.has_value());

    // 1334 x U+20AC is 1334 characters but 4002 bytes: refused on bytes, not characters.
    std::string euros;
    for (int i = 0; i < 1334; ++i)
        euros += "\xE2\x82\xAC";
    REQUIRE(euros.size() == kMaxReviewCommentBytes + 2);
    for (auto refuse : {mgr.approve(*id, "admin_user", euros),
                        mgr.reject(*id, "admin_user", std::string(kMaxReviewCommentBytes + 1, 'a'))}) {
        REQUIRE_FALSE(refuse.has_value());
        CHECK(refuse.error() == "comment too long (max 4000 bytes)");
    }
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "pending");

    // Exactly the cap is stored whole.
    const std::string at_cap(kMaxReviewCommentBytes, 'b');
    REQUIRE(mgr.approve(*id, "admin_user", at_cap).has_value());
    row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "approved");
    CHECK(row->review_comment == at_cap);
}

// ── Reject ─────────────────────────────────────────────────────────────────

TEST_CASE("ApprovalManager: reject sets status, reviewer, comment", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());

    auto reject_result = mgr.reject(*result, "admin_user", "Too risky");
    REQUIRE(reject_result.has_value());

    ApprovalQuery q;
    q.status = "rejected";
    auto rejected = mgr.query(q);
    REQUIRE(rejected.size() == 1);
    CHECK(rejected[0].status == "rejected");
    CHECK(rejected[0].reviewed_by == "admin_user");
    CHECK(rejected[0].review_comment == "Too risky");
    CHECK(rejected[0].reviewed_at > 0);
}

// ── Self-Approval Prevention ───────────────────────────────────────────────

TEST_CASE("ApprovalManager: self-approval prevented", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-1", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());

    // Same user cannot approve their own request
    auto approve_result = mgr.approve(*result, "operator1", "self-approve");
    CHECK(!approve_result.has_value());

    // Verify request is still pending
    CHECK(mgr.pending_count() == 1);
}

// ── Cannot Approve/Reject Already-Reviewed ─────────────────────────────────

TEST_CASE("ApprovalManager: cannot approve already approved", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());
    mgr.approve(*result, "admin1", "ok");

    auto approve2 = mgr.approve(*result, "admin2", "also ok");
    CHECK(!approve2.has_value());
}

TEST_CASE("ApprovalManager: cannot reject already approved", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());
    mgr.approve(*result, "admin1", "ok");

    auto reject_result = mgr.reject(*result, "admin2", "too late");
    CHECK(!reject_result.has_value());
}

TEST_CASE("ApprovalManager: cannot approve already rejected", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());
    mgr.reject(*result, "admin1", "denied");

    auto approve_result = mgr.approve(*result, "admin2", "wait, let me reconsider");
    CHECK(!approve_result.has_value());
}

TEST_CASE("ApprovalManager: cannot reject already rejected", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.submit("def-001", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(result.has_value());
    mgr.reject(*result, "admin1", "denied");

    auto reject2 = mgr.reject(*result, "admin2", "also denied");
    CHECK(!reject2.has_value());
}

// ── Approve/Reject Nonexistent ─────────────────────────────────────────────

TEST_CASE("ApprovalManager: approve nonexistent ID fails", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.approve("nonexistent-id", "admin1", "approving nothing");
    CHECK(!result.has_value());
}

TEST_CASE("ApprovalManager: reject nonexistent ID fails", "[pg][approval_manager]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto result = mgr.reject("nonexistent-id", "admin1", "rejecting nothing");
    CHECK(!result.has_value());
}

// ── Consumption traceability (PR #1796 H3/N2, SOC-2 CC7.2) ─────────────────

TEST_CASE("ApprovalManager: consume_ticket stamps consumed_by with the recalling principal",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());

    auto consumed = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(consumed.has_value());

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at > 0);
    CHECK(row->consumed_by == "operator1"); // who and when agree (same CAS UPDATE)
}

TEST_CASE("ApprovalManager: consume_ticket without a principal fails closed",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // An unattributable consumption would be a CC7.2 evidence hole.
    auto consumed = mgr.consume_ticket(*id, "", ApprovalOrigin::kMcp, {});
    CHECK(!consumed.has_value());
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at == 0); // ticket untouched — still consumable
}

TEST_CASE("ApprovalManager: consume_ticket replay is rejected and keeps the original consumer",
          "[pg][approval_manager][approval]") {
    // Replay by the SAME submitter, deliberately (#2442 submitter binding,
    // added after this test was written): a replay by a DIFFERENT principal
    // would now be refused by the binding check as kForeignSubmitter, BEFORE
    // ever reaching the CAS this test exists to pin — so using a different
    // principal here would silently stop testing replay protection at all
    // (the CAS's already-consumed guard could be deleted and this test would
    // still pass, refused for the wrong reason).
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());

    auto replay = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!replay.has_value());
    CHECK(replay.error().kind == ConsumeFailure::kNotConsumable);
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_by == "operator1"); // the losing recall never overwrites
}

// ── Mint-surface origin + reserved namespace (#2442) ───────────────────────
// The MCP recall matches a ticket on (definition_id, scope_expression) and
// does not bind the submitter, so a ticket minted elsewhere under an `mcp.`
// definition id is a ticket the MCP gate would accept.

TEST_CASE("ApprovalManager: minting into the mcp. namespace is deliberately NOT refused",
          "[pg][approval_manager][approval][security]") {
    // This asserts an ABSENCE on purpose, so that restoring the mint-time
    // refusal fails here rather than silently stranding operator content.
    //
    // #2442 is defended at REDEMPTION (see the foreign-origin cases below), not
    // at mint. Refusing here looks stricter and is worse: a pre-existing
    // definition under `mcp.` with a schedule re-submits via kSchedule on every
    // fire, so a mint-time refusal stops that schedule permanently, and moving a
    // schedule between definitions is not supported (#2742). Authoring a NEW
    // definition under the prefix is still refused, at the two authoring sites
    // that call `is_reserved_definition_id`.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto forged = mgr.submit("mcp.quarantine_device", "attacker", "{\"agent_id\":\"a1\"}", "",
                             ApprovalOrigin::kInstruction);
    REQUIRE(forged.has_value());

    auto from_schedule = mgr.submit("mcp.delete_tag", "operator1", "{}", "sched-1",
                                    ApprovalOrigin::kSchedule);
    REQUIRE(from_schedule.has_value());

    // Both were written, and both carry the surface they actually came from —
    // which is what the redemption guard reads.
    auto rows = mgr.query({});
    REQUIRE(rows.size() == 2);
    CHECK(mgr.get(*forged)->origin == ApprovalOrigin::kInstruction);
    CHECK(mgr.get(*from_schedule)->origin == ApprovalOrigin::kSchedule);
}

TEST_CASE("ApprovalManager: a declared origin is recorded on the ticket",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto instr = mgr.submit("inventory.audit", "operator1", "{}", "", ApprovalOrigin::kInstruction);
    REQUIRE(instr.has_value());
    auto sched = mgr.submit("inventory.audit", "operator2", "{}", "sched-1",
                            ApprovalOrigin::kSchedule);
    REQUIRE(sched.has_value());
    auto mcp = mgr.submit("mcp.delete_tag", "operator3", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(mcp.has_value());

    CHECK(mgr.get(*instr)->origin == ApprovalOrigin::kInstruction);
    CHECK(mgr.get(*sched)->origin == ApprovalOrigin::kSchedule);
    CHECK(mgr.get(*mcp)->origin == ApprovalOrigin::kMcp);
    CHECK(mgr.query({.submitted_by = "operator1"}).at(0).origin == ApprovalOrigin::kInstruction);
}

TEST_CASE("ApprovalManager: an undeclared submit still records kUnspecified, and it is "
          "refused at redemption",
          "[pg][approval_manager][approval][security]") {
    // Formerly the TETHER on the kUnspecified exemption ("an undeclared mint
    // records no origin and keeps the mcp. prefix"), back when the MCP gate
    // itself minted through this same undeclared path and the test asserted
    // that grant. #2442's closing half removed that exemption: the MCP mint
    // now declares ApprovalOrigin::kMcp explicitly (mcp_server.cpp), so no
    // production caller reaches this path any more. What remains worth
    // pinning is the DEFENSIVE property for a future caller that regresses —
    // omitting `origin` is now a compile error (no default), so this can only
    // happen via an explicit kUnspecified, and that must still decode and
    // still refuse, exactly like kUnrecognised.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kUnspecified);
    REQUIRE(id.has_value());
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->origin == ApprovalOrigin::kUnspecified); // still recorded honestly, not folded

    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    auto denied = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin); // refused, not granted
    CHECK(mgr.get(*id)->consumed_at == 0);
}

TEST_CASE("ApprovalManager: origin round-trips through its column text",
          "[pg][approval_manager][approval]") {
    CHECK(std::string_view(to_string(ApprovalOrigin::kInstruction)) == "instruction");
    CHECK(std::string_view(to_string(ApprovalOrigin::kSchedule)) == "schedule");
    CHECK(std::string_view(to_string(ApprovalOrigin::kMcp)) == "mcp");
    CHECK(std::string_view(to_string(ApprovalOrigin::kFileSearchJob)) == "file_search_job");
    CHECK(std::string_view(to_string(ApprovalOrigin::kUnspecified)).empty());

    CHECK(approval_origin_from_string("instruction") == ApprovalOrigin::kInstruction);
    CHECK(approval_origin_from_string("schedule") == ApprovalOrigin::kSchedule);
    CHECK(approval_origin_from_string("mcp") == ApprovalOrigin::kMcp);
    CHECK(approval_origin_from_string("file_search_job") == ApprovalOrigin::kFileSearchJob);
    CHECK(approval_origin_from_string("FILE_SEARCH_JOB") == ApprovalOrigin::kUnrecognised);
    // Empty is an undeclared mint — genuinely "no declared origin". It is not
    // the pre-column row: v7 rewrote those to the sentinel. Anything
    // unrecognised is NOT the same thing and must not decode as it.
    CHECK(approval_origin_from_string("") == ApprovalOrigin::kUnspecified);
    // NOT kUnspecified: both refuse at redemption today, but they are
    // different FACTS ("declared nothing" vs. "this build cannot attribute
    // it to any surface"), and folding an unknown string into kUnspecified
    // would erase that distinction in the stored evidence even though it
    // would not currently change whether the ticket redeems. See the
    // kUnrecognised case below.
    CHECK(approval_origin_from_string("MCP") == ApprovalOrigin::kUnrecognised);
    CHECK(approval_origin_from_string("nonsense") == ApprovalOrigin::kUnrecognised);
}

// "a pre-column row is back-filled to a fail-closed sentinel" (the SQLite v4
// -> v5/v6/v7 migration-ladder back-fill test) is DELETED, not ported —
// ADR-0065 folds the whole v1..v7 SQLite ladder into one PG v1 DDL
// (approval_manager.cpp's migrations()), so there is no pre-v5/pre-column
// intermediate state a fresh Postgres schema can ever be in, and nothing left
// for a back-fill migration to run against. The DECODE-side property this
// test also touched (an unrecognised stored value refuses, not grants) is
// pinned directly below by "a pre-v5 ticket cannot be redeemed" and by
// "an unrecognised origin column value is refused, not exempted" further down.

TEST_CASE("ApprovalManager: a pre-v5 ticket cannot be redeemed at the MCP recall",
          "[pg][approval_manager][approval][security]") {
    // THE POPULATION THE GUARD MISSED. A governance reviewer built this by
    // probe: mint through the REST instruction gate under an `mcp.`-prefixed
    // definition id, set origin to the sentinel v7 back-fills, and the recall
    // CONSUMED it — the exact cross-surface redemption #2442 exists to refuse,
    // still open for every row that predates the column.
    //
    // Driven through the store rather than the migration so it fails if the
    // DECODE ever folds an unknown value back into the granting case, not only
    // if the back-fill regresses. The migration half is pinned above.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.quarantine_device", "attacker", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kInstruction);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());

    // Rewrite the column to exactly what the SQLite-era v7 migration used to
    // back-fill (ADR-0065's port has no such migration on a fresh schema —
    // see the deleted-test note above — but the STORED VALUE this decodes is
    // still real data a future binary/corruption could produce).
    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res = pg::exec_params(
            lease.get(), "UPDATE approval_manager.approvals SET origin = 'legacy' WHERE id = $1",
            std::vector<std::string>{*id});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    REQUIRE(mgr.get(*id)->origin == ApprovalOrigin::kUnrecognised);

    auto denied = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(mgr.get(*id)->consumed_at == 0); // untouched — still evidence
}

// ── Pre-consume recheck (#2443) ────────────────────────────────────────────
// A ticket can sit approved-but-unconsumed for up to the 7-day TTL, so the
// state its effect assumes may drift. The recheck runs between the match and
// the CAS: a denial must leave the ticket RECALLABLE, because burning a
// human-approved capability on a no-op is the defect being fixed.

TEST_CASE("ApprovalManager: a failing pre-consume recheck denies WITHOUT consuming",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.confirm_engine_rotation", "operator1", "{\"token_id\":\"t1\"}", "",
                         ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());

    auto consumed = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, [](const Approval&) {
        return std::expected<void, std::string>(
            std::unexpected("rotation t1 already resolved; mint a fresh ticket"));
    });
    REQUIRE(!consumed.has_value());
    CHECK(consumed.error().kind == ConsumeFailure::kPrecondition);
    CHECK(consumed.error().message == "rotation t1 already resolved; mint a fresh ticket");

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "approved");
    CHECK(row->consumed_at == 0); // the CAS never ran
    CHECK(row->consumed_by.empty());
}

TEST_CASE("ApprovalManager: a ticket denied by the recheck is still consumable afterwards",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.confirm_engine_rotation", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    bool drifted = true;
    ConsumePrecondition recheck = [&drifted](const Approval&) -> std::expected<void, std::string> {
        if (drifted)
            return std::unexpected("state drifted");
        return {};
    };

    REQUIRE(!mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, recheck).has_value());
    drifted = false; // operator resolved the drift — the SAME ticket still works
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, recheck).has_value());

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at > 0);
    CHECK(row->consumed_by == "operator1");
}

TEST_CASE("ApprovalManager: the pre-consume recheck sees the matched ticket's own row",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());

    Approval seen;
    auto consumed = mgr.consume_ticket(*id, "operator1",
                                       ApprovalOrigin::kMcp,
                                       [&seen](const Approval& a) -> std::expected<void, std::string> {
                                           seen = a;
                                           return {};
                                       });
    REQUIRE(consumed.has_value());
    CHECK(seen.id == *id);
    CHECK(seen.definition_id == "mcp.delete_tag");
    CHECK(seen.scope_expression == "{\"agent_id\":\"a1\"}");
    CHECK(seen.submitted_by == "operator1");
    CHECK(seen.status == "approved"); // pre-CAS snapshot, so not yet consumed
    CHECK(seen.consumed_at == 0);
}

TEST_CASE("ApprovalManager: a non-consumable ticket is declined without running the recheck",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());

    // Replay by the SAME submitter, deliberately — a replay by a DIFFERENT
    // principal is refused earlier, by the #2442 submitter-binding check, as
    // kForeignSubmitter (see the submitter-binding test group below); this
    // case exists to pin the NotConsumable path specifically, which a
    // foreign-submitter replay would never reach.
    bool ran = false;
    auto replay = mgr.consume_ticket(*id, "operator1",
                                     ApprovalOrigin::kMcp,
                                     [&ran](const Approval&) -> std::expected<void, std::string> {
                                         ran = true;
                                         return {};
                                     });
    REQUIRE(!replay.has_value());
    CHECK(replay.error().kind == ConsumeFailure::kNotConsumable);
    CHECK(!ran); // the recheck may be costly or emit audit — spent tickets skip it

    // Same for a pending (never-approved) ticket and for an absent id.
    auto pending =
        mgr.submit("mcp.delete_tag", "operator1", "{\"n\":1}", "", ApprovalOrigin::kMcp);
    REQUIRE(pending.has_value());
    ran = false; // reset per sub-case so a regression names WHICH one regressed
    auto on_pending = mgr.consume_ticket(*pending, "operator1",
                                         ApprovalOrigin::kMcp,
                                         [&ran](const Approval&) -> std::expected<void, std::string> {
                                             ran = true;
                                             return {};
                                         });
    REQUIRE(!on_pending.has_value());
    CHECK(on_pending.error().kind == ConsumeFailure::kNotConsumable);

    ran = false;
    auto absent = mgr.consume_ticket("does-not-exist", "operator1",
                                     ApprovalOrigin::kMcp,
                                     [&ran](const Approval&) -> std::expected<void, std::string> {
                                         ran = true;
                                         return {};
                                     });
    REQUIRE(!absent.has_value());
    CHECK(absent.error().kind == ConsumeFailure::kNotConsumable);
    CHECK(!ran);
}

TEST_CASE("ApprovalManager: an empty precondition consumes exactly like no precondition at all",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_by == "operator1");
}

TEST_CASE("ApprovalManager: a missing principal fails closed on the recheck overload too",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    bool ran = false;
    auto consumed = mgr.consume_ticket(*id, "",
                                       ApprovalOrigin::kMcp,
                                       [&ran](const Approval&) -> std::expected<void, std::string> {
                                           ran = true;
                                           return {};
                                       });
    REQUIRE(!consumed.has_value());
    CHECK(consumed.error().kind == ConsumeFailure::kStoreError);
    CHECK(!ran); // argument validation precedes any callback
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at == 0);
}

TEST_CASE("ApprovalManager: the CAS still wins when the row is consumed during the recheck",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // The window the design deliberately accepts: row read, lock released,
    // callback runs, lock retaken, CAS runs. Force that exact interleaving by
    // consuming the ticket from inside the callback. The outer consume must
    // LOSE — a denial, never a second consume. The inner consume uses the
    // SAME principal as the outer one (#2442 submitter binding, added after
    // this test was written): a different principal would now be refused by
    // the binding check before ever reaching the CAS this test exercises,
    // which is a different property than the one under test here.
    auto outer =
        mgr.consume_ticket(*id, "operator1",
                           ApprovalOrigin::kMcp,
                           [&mgr, &id](const Approval&) -> std::expected<void, std::string> {
                               (void)mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
                               return {};
                           });
    REQUIRE(!outer.has_value());
    CHECK(outer.error().kind == ConsumeFailure::kNotConsumable);

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_by == "operator1"); // consumed exactly once, by the winner
}

TEST_CASE("ApprovalManager: a throwing recheck denies without consuming and does not escape",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // The callback is caller code running on an httplib worker. A throw must
    // not leave a store method as an exception, and must not be reported as a
    // decision the callback never made.
    auto threw = mgr.consume_ticket(
        *id, "operator1", ApprovalOrigin::kMcp, [](const Approval&) -> std::expected<void, std::string> {
            throw std::runtime_error("rotation lookup failed");
        });
    REQUIRE(!threw.has_value());
    CHECK(threw.error().kind == ConsumeFailure::kStoreError); // NOT kPrecondition
    CHECK(threw.error().message.find("pre-consume recheck failed") != std::string::npos);
    // The callback's own text must NOT ride along: this message reaches the MCP
    // envelope, and e.what() is unvetted. Asserting only the inclusion above
    // would still pass if someone appended it again.
    CHECK(threw.error().message.find("rotation lookup failed") == std::string::npos);
    CHECK(mgr.get(*id)->consumed_at == 0); // still recallable

    // A non-std throw takes the same path.
    auto odd = mgr.consume_ticket(
        *id, "operator1",
        ApprovalOrigin::kMcp,
        [](const Approval&) -> std::expected<void, std::string> { throw 42; });
    REQUIRE(!odd.has_value());
    CHECK(odd.error().kind == ConsumeFailure::kStoreError);
    CHECK(mgr.get(*id)->consumed_at == 0);
}

TEST_CASE("ApprovalManager: a store failure during the recheck is not reported as spent",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // The defect this whole seam re-introduced once: the pre-consume read used
    // get(), which reports a FAILED read and a missing row identically. Drop
    // the table to force a real read failure and confirm the caller is told the
    // store broke, NOT that its human-approved capability is spent.
    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res =
            pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    bool ran = false;
    auto r = mgr.consume_ticket(*id, "operator1",
                                ApprovalOrigin::kMcp,
                                [&ran](const Approval&) -> std::expected<void, std::string> {
                                    ran = true;
                                    return {};
                                });
    REQUIRE(!r.has_value());
    CHECK(r.error().kind == ConsumeFailure::kStoreError); // NOT kNotConsumable
    CHECK(!ran); // no row to hand the callback
    // The fault hit BEFORE the precondition block ever runs: consume_ticket's
    // unconditional #2442 origin+submitter binding-check read
    // (approval_manager.cpp's get_checked call ahead of the CAS) sees the
    // dropped table first, and this refusal is exactly what #2786 arm 1 says
    // must never be silently indistinguishable from an ordinary store error —
    // the flag and a real SQLSTATE must ride along.
    CHECK(r.error().binding_check_unevaluated);
    CHECK(!r.error().sqlstate.empty());

    // And the same read through get_checked directly.
    CHECK(!mgr.get_checked(*id).has_value());
}

// "migration v6 applies to an existing v5 store" is DELETED, not ported —
// same reason as the pre-column back-fill test above: ADR-0065's single PG
// v1 DDL has no v5/v6 intermediate state, and both indexes it pinned are
// simply part of that one DDL now (verified by inspection of
// approval_manager.cpp's migrations(), and exercised incidentally by every
// other test in this file that hits an indexed query path). The origin/dev
// SQLite-era counterpart also asserted `current_version(...) == 8` for the
// #1398 target_plugin/target_action columns — moot for the same reason.

TEST_CASE("ApprovalManager: the recheck may read the store without deadlocking",
          "[pg][approval_manager][approval]") {
    // The callback runs with mtx_ fully released (ADR-0065: mtx_ now scopes
    // ONLY submit()'s compound cap-check+sweep+insert — see approval_manager.hpp
    // — so consume_ticket and every read method it calls back into never touch
    // it at all), so a precondition that consults the approval store (a
    // plausible shape: "no newer ticket supersedes this one") is safe. The
    // SQLite-era version of this test needed a background thread + a bounded
    // timeout because a lock-held design would have self-deadlocked on a
    // non-recursive mutex; that hazard is now structurally impossible
    // (consume_ticket's CAS is a single atomic Postgres statement, needing no
    // app-level lock at all), so a synchronous call suffices to pin the
    // behavior.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    auto consumed = mgr.consume_ticket(
        *id, "operator1", ApprovalOrigin::kMcp, [&mgr](const Approval& a) -> std::expected<void, std::string> {
            (void)mgr.get(a.id);
            (void)mgr.pending_count();
            (void)mgr.query({});
            return {};
        });
    CHECK(consumed.has_value());
}

// ── Expiry sweep (PR #1796 N3 + L2) ────────────────────────────────────────
// The sweep runs lazily inside submit(). One shared 7-day window: pending
// tickets age out from submitted_at; approved-but-unconsumed tickets (leaked
// one-time capabilities) age out from reviewed_at. Counts come from stepping
// RETURNING rows, never sqlite3_changes() after step (#1033).

namespace {
/// Backdate a timestamp column directly — the sweep triggers on the NEXT
/// submit(), exactly like production (no test-only sweep entry point).
/// `column` is a fixed literal at every call site (never caller-supplied
/// text), so interpolating it into the SQL string carries no injection risk.
void backdate(pg::PgPool& pool, const std::string& id, const char* column, int64_t seconds_ago) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto sql = std::string("UPDATE approval_manager.approvals SET ") + column + " = " + column +
               " - $1 WHERE id = $2";
    pg::PgResult res = pg::exec_params(
        lease.get(), sql.c_str(), std::vector<std::string>{std::to_string(seconds_ago), id});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}
constexpr int64_t k8Days = 8 * 24 * 3600;
} // namespace

TEST_CASE("ApprovalManager: a full stale pending queue self-heals on the next submit "
          "(governance adversarial review 2026-08-31 — was permanently wedged)",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // At the cap, all 8 days old and expirable.
    yuzu::test::seed_pending(mgr_bundle.pool(), "stale-", ApprovalManager::kMaxPendingApprovals,
                             k8Days);

    // Before the fix, this returned "approval queue is full" and never ran
    // the expiry sweep, permanently wedging the store.
    auto id = mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(id.has_value());

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "pending");

    // The stale queue was swept, not just tolerated once.
    auto pending = mgr.pending_count();
    CHECK(pending == 1); // only the new one — all kMaxPendingApprovals stale rows expired
}

TEST_CASE("ApprovalManager: a full queue of NON-stale pending approvals still rejects",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // At the cap, fresh (not expirable) — the cap must still bind when there
    // is genuinely nothing for the sweep to clear.
    yuzu::test::seed_pending(mgr_bundle.pool(), "fresh-", ApprovalManager::kMaxPendingApprovals,
                             /*age_seconds=*/60);

    auto id = mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(!id.has_value());
    CHECK(id.error().find("queue is full") != std::string::npos);
}

TEST_CASE("ApprovalManager: stale pending approvals expire on the next submit",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto stale = mgr.submit("def-old", "operator1", "scope", "", ApprovalOrigin::kInstruction);
    REQUIRE(stale.has_value());
    backdate(mgr_bundle.pool(), *stale, "submitted_at", k8Days);

    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value()); // triggers the sweep

    auto row = mgr.get(*stale);
    REQUIRE(row.has_value());
    CHECK(row->status == "expired");
}

TEST_CASE("ApprovalManager: approved-but-unconsumed tickets expire 7 days after review",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());
    backdate(mgr_bundle.pool(), *id, "reviewed_at", k8Days);

    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value()); // triggers the sweep

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "expired"); // the leaked capability token is dead

    // An expired ticket is no longer consumable.
    auto consumed = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    CHECK(!consumed.has_value());
}

TEST_CASE("ApprovalManager: an approved ticket past its TTL is refused AT CONSUME, with no "
          "intervening submit() sweep (#6061)",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());
    backdate(mgr_bundle.pool(), *id, "reviewed_at", k8Days);

    // NO submit() here: only the consume CAS's own predicate can refuse this.
    auto row_before = mgr.get(*id);
    REQUIRE(row_before.has_value());
    REQUIRE(row_before->status == "approved"); // not swept

    auto consumed = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!consumed.has_value());
    CHECK(consumed.error().kind == ConsumeFailure::kExpired);
    CHECK(std::string(consume_denial_reason(consumed.error().kind)) == "expired");
    CHECK(consumed.error().message == kTicketExpiredMessage);

    // The refusal left the row untouched: unconsumed, still `approved` (the
    // sweep, not this path, owns the status transition).
    auto row_after = mgr.get(*id);
    REQUIRE(row_after.has_value());
    CHECK(row_after->status == "approved");
    CHECK(row_after->consumed_at == 0);
    CHECK(row_after->consumed_by.empty());

    // Once swept it is still refused, still as expired rather than "already used".
    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value());
    auto swept = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!swept.has_value());
    CHECK(swept.error().kind == ConsumeFailure::kExpired);
}

TEST_CASE("ApprovalManager: consume expiry boundary -- inside the TTL consumes, past it refuses",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto fresh = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    auto edge = mgr.submit("mcp.delete_tag", "operator1", "{ }", "", ApprovalOrigin::kMcp);
    REQUIRE(fresh.has_value());
    REQUIRE(edge.has_value());
    REQUIRE(mgr.approve(*fresh, "admin1", "").has_value());
    REQUIRE(mgr.approve(*edge, "admin1", "").has_value());
    // 6 days: well inside the window. TTL + 60s: just past it (60s margin keeps the
    // test off the inter-clock-skew knife edge without making the boundary vague).
    backdate(mgr_bundle.pool(), *fresh, "reviewed_at", 6 * 24 * 3600);
    backdate(mgr_bundle.pool(), *edge, "reviewed_at", kApprovalTicketTtlSeconds + 60);

    CHECK(mgr.consume_ticket(*fresh, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    auto refused = mgr.consume_ticket(*edge, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!refused.has_value());
    CHECK(refused.error().kind == ConsumeFailure::kExpired);
}

// ── Database-clock authority (#6061, governance UP-3 / UP-4) ───────────────
// reviewed_at used to be stamped from the writing process's clock while the consume
// CAS compared it with database now() and had NO upper bound: a far-future value was
// consumable (and never swept) for as long as the skew lasted, and a replica running
// days behind produced an approval that was already expired. The mirror: a
// forward-skewed replica's submit() sweep computed its cutoff from its own clock and
// expired every live ticket fleet-wide.

namespace {
int64_t db_now_epoch(pg::PgPool& pool) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    pg::PgResult res = pg::exec_params(lease.get(), "SELECT EXTRACT(EPOCH FROM now())::bigint",
                                       std::vector<std::string>{});
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return std::stoll(PQgetvalue(res.get(), 0, 0));
}
} // namespace

// NAME HONESTY (G8-QE-1): this test compares the stamps with database-clock bounds read in
// the same process on the same host, where the process clock and the database clock agree, so
// it proves the stamps are written and plausible -- it CANNOT observe which clock produced
// them. The clock SOURCE is pinned by the source tripwire further down ("review and consume
// stamps and every expiry cutoff are authored in-SQL").
TEST_CASE("ApprovalManager: reviewed_at and consumed_at are written and fall inside the "
          "call's window (clock SOURCE is pinned by the source tripwire)",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    const auto before = db_now_epoch(mgr_bundle.pool());
    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    const auto after = db_now_epoch(mgr_bundle.pool());

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->reviewed_at >= before);
    CHECK(row->reviewed_at <= after);
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    auto consumed = mgr.get(*id);
    REQUIRE(consumed.has_value());
    CHECK(consumed->consumed_at >= before);
    CHECK(consumed->consumed_at <= db_now_epoch(mgr_bundle.pool()));
}

TEST_CASE("ApprovalManager: an approved ticket reviewed in the future is not consumable, and "
          "the slack boundary holds",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto far = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    auto within = mgr.submit("mcp.delete_tag", "operator1", "{ }", "", ApprovalOrigin::kMcp);
    auto beyond = mgr.submit("mcp.delete_tag", "operator1", "{  }", "", ApprovalOrigin::kMcp);
    REQUIRE(far.has_value());
    REQUIRE(within.has_value());
    REQUIRE(beyond.has_value());
    for (const auto* t : {&*far, &*within, &*beyond})
        REQUIRE(mgr.approve(*t, "admin1", "").has_value());
    // A negative age moves reviewed_at forward. Slack is 300s: 100s ahead is a healthy row
    // read at the edge of a clock tick; 1h and 10y ahead are not.
    backdate(mgr_bundle.pool(), *far, "reviewed_at", -10LL * 365 * 24 * 3600);
    backdate(mgr_bundle.pool(), *within, "reviewed_at", -100);
    backdate(mgr_bundle.pool(), *beyond, "reviewed_at", -3600);

    auto far_r = mgr.consume_ticket(*far, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!far_r.has_value());
    CHECK(far_r.error().kind == ConsumeFailure::kExpired);
    auto beyond_r = mgr.consume_ticket(*beyond, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!beyond_r.has_value());
    CHECK(beyond_r.error().kind == ConsumeFailure::kExpired);
    CHECK(mgr.consume_ticket(*within, "operator1", ApprovalOrigin::kMcp, {}).has_value());

    // The refusals touched nothing.
    auto row = mgr.get(*far);
    REQUIRE(row.has_value());
    CHECK(row->status == "approved");
    CHECK(row->consumed_at == 0);

    // A not-live ticket is also swept (it would otherwise sit `approved` forever).
    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value());
    auto swept = mgr.get(*far);
    REQUIRE(swept.has_value());
    CHECK(swept->status == "expired");
}

// NAME HONESTY (G8-QE-1): 6-day-old rows survive an app-clock cutoff too, so this proves live
// tickets inside the TTL survive the sweep, not that the cutoff is database time (pinned by
// the source tripwire below).
TEST_CASE("ApprovalManager: submit() sweep leaves live tickets of every age inside the TTL",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // A pending ticket 6 days old and an approved one reviewed 6 days ago are LIVE; a sweep
    // on any replica must leave them (the old app-clock cutoff expired them on a replica
    // whose clock ran ahead).
    auto pending = mgr.submit("def-live-pending", "operator1", "scope", "",
                              ApprovalOrigin::kInstruction);
    auto approved = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(pending.has_value());
    REQUIRE(approved.has_value());
    REQUIRE(mgr.approve(*approved, "admin1", "").has_value());
    backdate(mgr_bundle.pool(), *pending, "submitted_at", 6 * 24 * 3600);
    backdate(mgr_bundle.pool(), *approved, "reviewed_at", 6 * 24 * 3600);

    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value()); // sweep
    auto p = mgr.get(*pending);
    auto a = mgr.get(*approved);
    REQUIRE(p.has_value());
    REQUIRE(a.has_value());
    CHECK(p->status == "pending");
    CHECK(a->status == "approved");
    CHECK(mgr.consume_ticket(*approved, "operator1", ApprovalOrigin::kMcp, {}).has_value());
}

namespace {
// approval_manager.cpp with `//` and `/* */` comments removed (plain-string-literal aware),
// so a comment that merely names an identifier is not counted as a code site.
// LIMITS (R3-QE-2): character literals and raw strings are NOT handled -- a '"' char literal
// or R"(...)" would desynchronise the string state -- and statement_from() ends at the first
// ';' (so a ';' inside a SQL literal truncates a statement). The file has none of these; the
// helper REQUIREs that no char-literal quote or raw string occurs so the day one is added this
// fails loudly instead of silently mis-scanning.
std::string server_code_without_comments(const char* file) {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / file);
    REQUIRE(in.is_open());
    const std::string src{std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    REQUIRE(src.find("'\"'") == std::string::npos);  // no '"' char literal
    REQUIRE(src.find("'\\\"'") == std::string::npos); // no '\"' char literal
    for (auto pos = src.find("R\""); pos != std::string::npos; pos = src.find("R\"", pos + 1)) {
        // `R"` preceded by an identifier character is the tail of a name, not a raw string.
        const bool ident_tail =
            pos > 0 && (std::isalnum(static_cast<unsigned char>(src[pos - 1])) || src[pos - 1] == '_');
        REQUIRE(ident_tail); // no raw string literal
    }
    std::string out;
    bool in_str = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        if (in_str) {
            out += c;
            if (c == '\\' && i + 1 < src.size())
                out += src[++i];
            else if (c == '"')
                in_str = false;
            continue;
        }
        if (c == '"') {
            in_str = true;
            out += c;
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            while (i < src.size() && src[i] != '\n')
                ++i;
            out += '\n';
        } else if (c == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            const auto end = src.find("*/", i + 2);
            REQUIRE(end != std::string::npos); // an unterminated block comment
            i = end + 1;                       // skip past "*/"
            out += ' ';                        // a comment is whitespace to the tokenizer
        } else {
            out += c;
        }
    }
    return out;
}

std::string approval_manager_code_without_comments() {
    return server_code_without_comments("approval_manager.cpp");
}

std::size_t count_occurrences(const std::string& hay, std::string_view needle) {
    std::size_t n = 0;
    for (auto pos = hay.find(needle); pos != std::string::npos; pos = hay.find(needle, pos + 1))
        ++n;
    return n;
}

// The statement that starts at `anchor`, through its terminating ';' ("" if the anchor is
// absent, which the callers REQUIRE against so a refactor that renames it fails loudly).
std::string statement_from(const std::string& code, std::string_view anchor) {
    const auto pos = code.find(anchor);
    if (pos == std::string::npos)
        return {};
    const auto semi = code.find(';', pos);
    return code.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos + 1);
}
} // namespace

namespace {
// The banned-clock needle lists and the ONE matcher both tripwires below use, shared so the
// positive control can exercise exactly what the real checks run. The haystacks are
// lower-cased, so every needle must be lower case or it can never match.
bool tripwire_matches(const std::string& lowercased_haystack, std::string_view needle) {
    return lowercased_haystack.find(needle) != std::string::npos;
}
const std::vector<std::string_view>& approval_manager_banned_needles() {
    static const std::vector<std::string_view> v = {
        "system_clock", "steady_clock", "high_resolution_clock", "utc_clock", "tai_clock",
        "gps_clock", "file_clock", "clock_gettime", "gettimeofday", "time_t", "std::time(",
        "time(nullptr)", "time(null)", "time(0)", "time(&", "localtime", "gmtime", ".now(",
        "now (", "clock(", "clock_timestamp", "current_timestamp", "statement_timestamp",
        "transaction_timestamp", "localtimestamp"};
    return v;
}
const std::vector<std::string_view>& schedule_path_banned_needles() {
    static const std::vector<std::string_view> v = {
        "steady_clock", "high_resolution_clock", "utc_clock", "tai_clock", "gps_clock",
        "file_clock", "clock_gettime", "gettimeofday", "std::time(", "time(nullptr)",
        "time(null)", "time(0)", "localtime", "gmtime"};
    return v;
}
} // namespace

// G8-QE-1 / R3-QE-1 (UP-3/UP-4 closure evidence), tightened by #6096. The skew defect cannot
// be simulated in-process (the database clock is not injectable, and the behavioural tests
// above run both clocks on one host), so this pins the CAUSE at the source: EVERY stamp and
// cutoff -- submitted_at, reviewed_at, consumed_at (consume CAS and the schedule-origin
// retire), the consume expiry diagnostic, ticket_is_live(), the shared liveness predicate and
// both submit() sweeps -- is authored in-SQL from the database clock (kDbNowEpochSql, except
// the consume liveness test, which uses kDbWallEpochSql: #6062 sg-6), and approval_manager.cpp
// reads NO process clock at all. Adding a clock read of ANY spelling fails here.
TEST_CASE("ApprovalManager: every stamp and expiry cutoff is authored in-SQL from the database "
          "clock; approval_manager.cpp reads no process clock (UP-3/UP-4/#6096 source tripwire)",
          "[approval_manager][approval]") {
    const std::string code = approval_manager_code_without_comments();
    // Matching is case-insensitive: SQL is case-blind, so `NOW()` or `Current_Timestamp` must
    // not slip past a lower-case ban. `code` keeps the original case for the named-statement
    // lookups below, which anchor on camel-case identifiers.
    std::string lc = code;
    for (auto& ch : lc)
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));

    // (a) No process clock. `::now(` catches every chrono clock; the list below catches every
    // other way to read a clock from C++ code or SQL, so a new cutoff cannot slip in under a
    // spelling an exact-match check would miss (R3-QE-1).
    CHECK(count_occurrences(lc, "::now(") == 0);
    CHECK(count_occurrences(lc, "submit_stamp_epoch") == 0);
    // The haystack is lower-cased, so every needle must be lower case or it can never match.
    for (const std::string_view banned : approval_manager_banned_needles()) {
        INFO("banned clock API: " << banned);
        CHECK(std::none_of(banned.begin(), banned.end(),
                           [](unsigned char ch) { return std::isupper(ch) != 0; }));
        // The one exemption (#6062 sg-6): the DATABASE's wall clock, spelled once, in
        // kDbWallEpochSql, for the consume liveness test on a caller-held transaction, where
        // `now()` is the transaction start. It is the same clock, not a per-replica one.
        if (banned == "clock_timestamp")
            continue;
        CHECK_FALSE(tripwire_matches(lc, banned));
    }
    CHECK(count_occurrences(lc, "clock_timestamp") == 1);
    const auto db_wall_def = statement_from(code, "constexpr const char* kDbWallEpochSql");
    REQUIRE_FALSE(db_wall_def.empty());
    CHECK(db_wall_def.find("clock_timestamp()") != std::string::npos);
    // The one database clock: SQL `now()` (any case) appears only in kDbNowEpochSql's own
    // definition.
    CHECK(count_occurrences(lc, "now()") == 1);
    const auto db_now_def = statement_from(code, "constexpr const char* kDbNowEpochSql");
    REQUIRE_FALSE(db_now_def.empty());
    CHECK(db_now_def.find("now()") != std::string::npos);

    // (b) The database clock: each stamp / cutoff statement names kDbNowEpochSql (directly or
    // via the shared liveness predicate).
    const auto review = statement_from(code, "const std::string review_sql");
    const auto consume = statement_from(code, "const std::string consume_sql");
    const auto retire = statement_from(code, "const std::string retire_sql");
    // The v2 migration's data UPDATE (#6096) is on the same clock and reads no process one.
    const auto migration_v2 = statement_from(code, "UPDATE approvals SET consumed_at = ");
    const auto why = statement_from(code, "const std::string why_sql"); // consume's diagnostic
    const auto db_now = statement_from(code, "const std::string db_now");
    const auto insert = statement_from(code, "const std::string insert_sql");
    const auto sweep_pending = statement_from(code, "const std::string sweep_pending_sql");
    const auto sweep_approved = statement_from(code, "const std::string sweep_approved_sql");
    const auto live_now = statement_from(code, "const std::string now =");
    const auto live_stmt = statement_from(code, "const std::string live_sql");
    // ApprovalManager::ticket_is_live()'s own query (not the live_sql local in submit()).
    constexpr std::string_view kIsLiveAnchor =
        "const std::string sql = \"SELECT 1 FROM approval_manager.approvals WHERE id = $1 AND \"";
    CHECK(count_occurrences(code, kIsLiveAnchor) == 1);
    const auto is_live = statement_from(code, kIsLiveAnchor);
    for (const auto* stmt : {&review, &consume, &retire, &migration_v2, &why, &db_now, &insert, &sweep_pending,
                             &sweep_approved, &live_now, &live_stmt, &is_live})
        REQUIRE_FALSE(stmt->empty());

    CHECK(review.find("kDbNowEpochSql") != std::string::npos);   // reviewed_at
    CHECK(consume.find("kDbNowEpochSql") != std::string::npos);  // consumed_at
    CHECK(retire.find("kDbNowEpochSql") != std::string::npos);   // consumed_at, schedule retire
    CHECK(migration_v2.find("kDbNowEpochSql") != std::string::npos); // consumed_at, v2 migration
    // Structural pin (not PG-gated): the v2 data step is bounded by a transaction-local 300 s
    // statement timeout. migrations() is file-local, so pin the source text just before the
    // UPDATE. (A behavioural check would need a table large enough to hit the timeout.)
    {
        const auto at = code.find("UPDATE approvals SET consumed_at = ");
        REQUIRE(at != std::string::npos);
        const auto from = at > 120 ? at - 120 : 0;
        CHECK(code.substr(from, at - from).find("SET LOCAL statement_timeout = '300s';") !=
              std::string::npos);
    }
    // The consume CAS and its diagnostic read test liveness on the wall clock (#6062 sg-6):
    // both pass `true` to the shared predicate, so they cannot drift apart or back to `now()`.
    constexpr std::string_view kLiveCall = "ticket_live_sql(";
    for (const auto* stmt : {&consume, &why}) {
        const auto at = stmt->find(kLiveCall);
        REQUIRE(at != std::string::npos);
        // The comment stripper leaves blanks where `/*wall_clock=*/` was; the first real
        // token of the argument list must be `true`, not merely a `true` nearby.
        const auto arg = stmt->find_first_not_of(" \t\r\n", at + kLiveCall.size());
        REQUIRE(arg != std::string::npos);
        CHECK(stmt->compare(arg, 5, "true)") == 0);
    }
    // The predicate itself: the parameter really selects the wall clock, the default is the
    // transaction-start clock, and BOTH bounds are measured on the selected clock. Without
    // this a swapped ternary, or a bound rewritten to name kDbNowEpochSql directly, would pass
    // everything above on a machine with no Postgres (the behavioural test is PG-gated and
    // covers only the lower bound).
    CHECK(count_occurrences(code, "std::string ticket_live_sql(bool wall_clock = false) {") == 1);
    CHECK(live_now.find("wall_clock ? kDbWallEpochSql : kDbNowEpochSql") != std::string::npos);
    CHECK(count_occurrences(code, "kDbWallEpochSql") == 2); // its definition and that one use
    CHECK(count_occurrences(code, "+ now +") == 2);         // the lower and the upper bound
    CHECK(is_live.find("ticket_live_sql()") != std::string::npos); // ticket_is_live()
    CHECK(db_now.find("kDbNowEpochSql") != std::string::npos);   // the pending-sweep cutoff
    CHECK(sweep_pending.find("db_now") != std::string::npos);
    // submitted_at (#6096): the INSERT concatenates db_now into the VALUES list rather than
    // binding a C++-authored value, so there is no `submitted_at` parameter left to stamp.
    // The INSERT also carries #6062's three bound columns as the LAST parameters ($9..$11), so
    // "no $9" no longer says this; the position does: db_now sits in the submitted_at slot
    // (fifth VALUES entry, between submitted_by's $3 and the reviewed_by/at/comment literals).
    CHECK(insert.find("db_now") != std::string::npos);
    CHECK(insert.find("$3,\" + db_now + \",'',0,'',$4,") != std::string::npos);
    CHECK(live_now.find("kDbNowEpochSql") != std::string::npos); // the liveness predicate
    CHECK(live_stmt.find("ticket_live_sql()") != std::string::npos);
    CHECK(sweep_approved.find("live_sql") != std::string::npos); // approved sweep cutoff
}

// Positive control for both tripwires: a fixture holding EVERY needle must be matched by the
// same matcher the real checks use, so a needle that can never match (a typo, an upper-case
// letter against a lower-cased haystack) fails here instead of silently guarding nothing.
TEST_CASE("Clock tripwires: every banned needle can actually match (positive control, #6096)",
          "[approval_manager][approval][6096]") {
    for (const auto* list : {&approval_manager_banned_needles(), &schedule_path_banned_needles()}) {
        std::string fixture;
        for (const std::string_view needle : *list) {
            fixture += needle;
            fixture += " ";
        }
        for (const std::string_view needle : *list) {
            INFO("needle: " << needle);
            CHECK(tripwire_matches(fixture, needle));
            CHECK_FALSE(tripwire_matches(std::string("benign code"), needle));
        }
    }
    // The matcher is case-sensitive over a lower-cased haystack, which is why the real tripwires
    // lower-case first: an upper-case spelling in the source is only caught after lower-casing.
    CHECK_FALSE(tripwire_matches("steady_clock", "STEADY_CLOCK"));
}

// #6096. The approval path's remaining process-clock reads are an allow-listed, documented
// set, asserted by exact count so a new site fails loudly. ScheduleEngine's stamps
// (created_at, last_executed_at, next_execution_at and the due-ness comparison) are
// process-clock due-ness bookkeeping and are INFORMATIONAL for approvals now: no approval
// decision compares a ticket's database-authored stamp with them. ScheduleRunner reads the
// process clock only for the timestamp on its audit rows and the arming-hold lapse time. If you are adding a read to either
// file, decide consciously that it cannot feed an approval decision, then bump the count.
TEST_CASE("Schedule path: the process-clock reads are an allow-listed, documented set "
          "(#6096)",
          "[approval_manager][approval][schedule]") {
    const std::string runner = server_code_without_comments("schedule_runner.cpp");
    const std::string engine = server_code_without_comments("schedule_engine.cpp");

    // Runner: exactly one clock read (now_epoch()), called at two sites: audit()'s timestamp and the
    // arming hold's default clock (WP06 F53: when to ask an UNAVAILABLE arming check again; it decides
    // nothing about a ticket and a test replaces it with Deps::now_epoch_fn).
    CHECK(count_occurrences(runner, "::now(") == 1);
    CHECK(count_occurrences(runner, "system_clock::now") == 1);
    CHECK(count_occurrences(runner, "now_epoch(") == 3); // definition + audit() + the hold clock
    // Engine: exactly one clock read (now_epoch()), called at its four due-ness stamp sites
    // (next-due computation, create's created_at, evaluate_due, advance's last_executed_at).
    CHECK(count_occurrences(engine, "::now(") == 1);
    CHECK(count_occurrences(engine, "system_clock::now") == 1);
    CHECK(count_occurrences(engine, "now_epoch(") == 5); // definition + four stamp sites
    // Case-insensitive, like the approval_manager.cpp tripwire above.
    auto lower = [](std::string text) {
        for (auto& ch : text)
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        return text;
    };
    const std::string runner_lc = lower(runner);
    const std::string engine_lc = lower(engine);
    for (const std::string_view banned : schedule_path_banned_needles())
        CHECK(std::none_of(banned.begin(), banned.end(),
                           [](unsigned char ch) { return std::isupper(ch) != 0; }));
    for (const auto* code : {&runner_lc, &engine_lc})
        for (const std::string_view banned : schedule_path_banned_needles()) {
            INFO("banned clock API: " << banned);
            CHECK_FALSE(tripwire_matches(*code, banned));
        }
    // The runner no longer compares a ticket stamp with a schedule stamp at all.
    CHECK(runner.find("ticket_is_current") == std::string::npos);
    CHECK(runner.find("submitted_at") == std::string::npos);
}

// #6096: submitted_at is authored by the DATABASE in submit(), the same clock as every other
// stamp. The database clock is not injectable, so assert the origin directly: read the
// database's own clock on a second connection immediately before and after the submit and
// require the stored stamp inside that window. PLAIN STATEMENT OF THE LIMIT: on one host a
// process-clock stamp would also fall inside this window, so THIS test cannot fail on the
// defect; the source tripwire above (zero process-clock reads in approval_manager.cpp, the
// INSERT binds no submitted_at parameter) is the guard. This test pins only the observable
// behaviour and that the stamp is within the database's reading of `now()`.
TEST_CASE("ApprovalManager: submitted_at is authored by the database clock (#6096)",
          "[pg][approval_manager][approval][6096]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto db_epoch = [&] {
        yuzu::server::pg::PgConn conn{PQconnectdb(mgr_bundle.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{
            PQexec(conn.get(), "SELECT EXTRACT(EPOCH FROM now())::bigint")};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return static_cast<int64_t>(std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10));
    };
    const int64_t before = db_epoch();
    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    const int64_t after = db_epoch();
    REQUIRE(id.has_value());
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->submitted_at >= before);
    CHECK(row->submitted_at <= after);
}

// #6096: the schedule-origin retire settles every unsettled approved/rejected ticket of ONE
// schedule, by a guarded UPDATE on consumed_at = 0.
TEST_CASE("ApprovalManager::retire_schedule_tickets: settles a schedule's unsettled "
          "approved and rejected tickets, once",
          "[pg][approval_manager][approval][6096]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto mint = [&](const std::string& schedule_id) {
        auto id = mgr.submit("def-1", "operator1", "scope", schedule_id, ApprovalOrigin::kSchedule,
                             "procs", "list");
        REQUIRE(id.has_value());
        return *id;
    };
    auto db_epoch = [&] {
        yuzu::server::pg::PgConn conn{PQconnectdb(mgr_bundle.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        yuzu::server::pg::PgResult r{PQexec(conn.get(), "SELECT EXTRACT(EPOCH FROM now())::bigint")};
        REQUIRE(r.status() == PGRES_TUPLES_OK);
        return static_cast<int64_t>(std::strtoll(PQgetvalue(r.get(), 0, 0), nullptr, 10));
    };

    SECTION("approved and rejected are retired, pending and other schedules are not") {
        const auto approved = mint("sched-a");
        const auto rejected = mint("sched-a");
        const auto pending = mint("sched-a");
        const auto other = mint("sched-b");
        REQUIRE(mgr.approve(approved, "boss", "ok").has_value());
        REQUIRE(mgr.reject(rejected, "boss", "no").has_value());
        REQUIRE(mgr.approve(other, "boss", "ok").has_value());

        const int64_t before = db_epoch();
        auto n = mgr.retire_schedule_tickets("sched-a", "sched-a:42",
                                             {approved, rejected, pending, other});
        const int64_t after = db_epoch();
        REQUIRE(n.has_value());
        CHECK(*n == 2);

        for (const auto& id : {approved, rejected}) {
            auto row = mgr.get(id);
            REQUIRE(row.has_value());
            CHECK(row->consumed_at >= before); // database time
            CHECK(row->consumed_at <= after);
            CHECK(row->consumed_by == "schedule:sched-a:42"); // never empty
        }
        CHECK(mgr.get(approved)->status == "approved"); // status is untouched
        CHECK(mgr.get(rejected)->status == "rejected");
        CHECK(mgr.get(pending)->consumed_at == 0);
        CHECK(mgr.get(pending)->status == "pending");
        CHECK(mgr.get(other)->consumed_at == 0);

        auto again = mgr.retire_schedule_tickets("sched-a", "sched-a:43",
                                                 {approved, rejected, pending, other});
        REQUIRE(again.has_value());
        CHECK(*again == 0); // a repeat is not an error and rewrites nothing
        CHECK(mgr.get(approved)->consumed_by == "schedule:sched-a:42");
    }

    SECTION("nothing to retire is 0, not an error") {
        auto n = mgr.retire_schedule_tickets("sched-none", "sched-none:1", {"no-such-id"});
        REQUIRE(n.has_value());
        CHECK(*n == 0);
    }

    SECTION("an interactive ticket (empty schedule id) is never matched") {
        auto id = mgr.submit("def-1", "operator1", "scope", "", ApprovalOrigin::kInstruction);
        REQUIRE(id.has_value());
        REQUIRE(mgr.approve(*id, "boss", "ok").has_value());
        CHECK_FALSE(mgr.retire_schedule_tickets("", "x:1", {*id}).has_value()); // refused outright
        CHECK(mgr.get(*id)->consumed_at == 0);
    }

    SECTION("only the observed ids are settled; empty ids touch nothing") {
        const auto seen = mint("sched-a");
        const auto later = mint("sched-a"); // approved after the caller's snapshot
        REQUIRE(mgr.approve(seen, "boss", "ok").has_value());
        REQUIRE(mgr.approve(later, "boss", "ok").has_value());

        auto none = mgr.retire_schedule_tickets("sched-a", "sched-a:1", {});
        REQUIRE(none.has_value());
        CHECK(*none == 0);
        CHECK(mgr.get(seen)->consumed_at == 0);

        auto n = mgr.retire_schedule_tickets("sched-a", "sched-a:1", {seen});
        REQUIRE(n.has_value());
        CHECK(*n == 1);
        CHECK(mgr.get(seen)->consumed_at != 0);
        CHECK(mgr.get(later)->consumed_at == 0); // a stale caller cannot settle a successor

        // A stale replica re-running the same retire cannot settle it either.
        auto stale = mgr.retire_schedule_tickets("sched-a", "sched-a:1", {seen});
        REQUIRE(stale.has_value());
        CHECK(*stale == 0);
        CHECK(mgr.get(later)->consumed_at == 0);
    }

    SECTION("ids are escaped, not interpreted") {
        const auto id = mint("sched-a");
        REQUIRE(mgr.approve(id, "boss", "ok").has_value());
        auto n = mgr.retire_schedule_tickets("sched-a", "sched-a:1",
                                             {"a\"b", "c\\d", "e,f", "{g}", id});
        REQUIRE(n.has_value()); // no SQL error from hostile element text
        CHECK(*n == 1);
        CHECK(mgr.get(id)->consumed_at != 0);
    }

    SECTION("consumed_by is never written empty") {
        CHECK_FALSE(mgr.retire_schedule_tickets("sched-a", "", {"x"}).has_value());
        CHECK_FALSE(mgr.retire_schedule_tickets("", "sched-a:1", {"x"}).has_value());
    }

    SECTION("concurrent callers retire each ticket exactly once between them") {
        std::vector<std::string> ids;
        for (int i = 0; i < 5; ++i) {
            ids.push_back(mint("sched-a"));
            REQUIRE(mgr.approve(ids.back(), "boss", "ok").has_value());
        }
        std::atomic<int> total{0};
        std::atomic<int> errors{0};
        std::vector<std::thread> threads;
        for (int i = 0; i < 4; ++i)
            threads.emplace_back([&, i] {
                auto r = mgr.retire_schedule_tickets("sched-a", "sched-a:" + std::to_string(i), ids);
                if (!r)
                    ++errors;
                else
                    total += *r;
            });
        for (auto& t : threads)
            t.join();
        CHECK(errors.load() == 0);
        CHECK(total.load() == 5);
    }

    SECTION("a store failure is an error, not 0") {
        pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                                .size = 1,
                                .connect_timeout_s = 1}};
        ApprovalManager dead{unreachable};
        CHECK_FALSE(dead.is_open());
        CHECK_FALSE(dead.retire_schedule_tickets("x", "x:1", {"a"}).has_value());
    }

    SECTION("consume_ticket still refuses a schedule-origin ticket") {
        const auto id = mint("sched-a");
        REQUIRE(mgr.approve(id, "boss", "ok").has_value());
        // consume_ticket now takes the surface the CALLER redeems for (#6062). The MCP recall
        // is the only production caller and declares kMcp; a schedule-origin ticket is not
        // an MCP ticket. An undeclared surface (kUnspecified) refuses whatever the row says.
        for (const auto declared : {ApprovalOrigin::kMcp, ApprovalOrigin::kUnspecified}) {
            auto c = mgr.consume_ticket(id, "operator1", declared, {});
            REQUIRE_FALSE(c.has_value());
            CHECK(c.error().kind == ConsumeFailure::kForeignOrigin);
            CHECK(mgr.get(id)->consumed_at == 0);
        }
    }
}

// #6096: consuming a schedule ticket must not change what the REST/MCP list routes emit.
TEST_CASE("approval_row_json: the list shape is unchanged by settling a schedule ticket (#6096)",
          "[pg][approval_manager][approval][6096]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto id = mgr.submit("def-1", "operator1", "scope", "sched-a", ApprovalOrigin::kSchedule,
                         "procs", "list");
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "boss", "ok").has_value());
    const auto before = approval_row_json(*mgr.get(*id), ApprovalReadTier::kFull);
    REQUIRE(mgr.retire_schedule_tickets("sched-a", "sched-a:1", {*id}).has_value());
    const auto after = approval_row_json(*mgr.get(*id), ApprovalReadTier::kFull);
    CHECK(before == after);
    CHECK(after.size() == 9);
    CHECK_FALSE(after.contains("consumed_at"));
    CHECK_FALSE(after.contains("consumed_by"));
}

// #6096: the v2 migration retires every pre-upgrade unsettled schedule ticket, once, with no
// clock comparison. Seed a database at v1 (schema-qualified copy of the v1 DDL, the
// test_access_review_store.cpp technique), then let the real constructor run the runner.
TEST_CASE("ApprovalManager: the v2 migration retires pre-upgrade schedule tickets only (#6096)",
          "[pg][approval_manager][approval][6096]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult setup{PQexec(
            conn.get(),
            "CREATE TABLE public.schema_meta (store TEXT PRIMARY KEY, version INTEGER NOT NULL, "
            "  upgraded_at BIGINT NOT NULL);"
            "CREATE SCHEMA approval_manager;"
            "CREATE TABLE approval_manager.approvals ("
            "  id TEXT PRIMARY KEY, definition_id TEXT NOT NULL,"
            "  status TEXT NOT NULL DEFAULT 'pending', submitted_by TEXT NOT NULL DEFAULT '',"
            "  submitted_at BIGINT NOT NULL DEFAULT 0, reviewed_by TEXT NOT NULL DEFAULT '',"
            "  reviewed_at BIGINT NOT NULL DEFAULT 0, review_comment TEXT NOT NULL DEFAULT '',"
            "  scope_expression TEXT NOT NULL DEFAULT '', consumed_at BIGINT NOT NULL DEFAULT 0,"
            "  consumed_by TEXT NOT NULL DEFAULT '', schedule_id TEXT NOT NULL DEFAULT '',"
            "  origin TEXT NOT NULL DEFAULT '', target_plugin TEXT NOT NULL DEFAULT '',"
            "  target_action TEXT NOT NULL DEFAULT '');"
            "INSERT INTO public.schema_meta (store, version, upgraded_at) "
            "  VALUES ('approval_manager', 1, extract(epoch FROM now())::bigint);"
            // approved + rejected schedule tickets (unsettled), a pending one, an already
            // settled one, an interactive approved one, and an MCP-origin approved one.
            "INSERT INTO approval_manager.approvals (id, definition_id, status, schedule_id, "
            "  consumed_at, consumed_by, origin) VALUES "
            "('s-approved','d','approved','sched-a',0,'','schedule'),"
            "('s-rejected','d','rejected','sched-a',0,'','schedule'),"
            "('s-pending','d','pending','sched-a',0,'','schedule'),"
            "('s-settled','d','approved','sched-a',123,'someone','schedule'),"
            "('i-approved','d','approved','',0,'','instruction'),"
            "('m-approved','d','approved','',0,'','mcp');")};
        REQUIRE(setup.ok());
    }
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ApprovalManager mgr{pool};
    REQUIRE(mgr.is_open());

    for (const char* id : {"s-approved", "s-rejected"}) {
        auto row = mgr.get(id);
        REQUIRE(row.has_value());
        CHECK(row->consumed_at != 0);
        CHECK(row->consumed_by == "schedule:legacy-6096");
        CHECK(row->status == (std::string(id) == "s-approved" ? "approved" : "rejected"));
    }
    CHECK(mgr.get("s-pending")->consumed_at == 0);
    CHECK(mgr.get("s-settled")->consumed_at == 123);
    CHECK(mgr.get("s-settled")->consumed_by == "someone");
    CHECK(mgr.get("i-approved")->consumed_at == 0);
    CHECK(mgr.get("m-approved")->consumed_at == 0);

    // Idempotent and once per database: a second construction at v2 does not run it again, and
    // a ticket settled after the migration is left alone.
    auto fresh = mgr.submit("d", "op", "", "sched-a", ApprovalOrigin::kSchedule, "p", "a");
    REQUIRE(fresh.has_value());
    REQUIRE(mgr.approve(*fresh, "boss", "ok").has_value());
    ApprovalManager again{pool};
    REQUIRE(again.is_open());
    CHECK(again.get(*fresh)->consumed_at == 0);
}

TEST_CASE("ApprovalManager::ticket_is_live: the shared liveness predicate",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    // Pending: not an approved ticket, so not live.
    auto pending = mgr.ticket_is_live(*id);
    REQUIRE(pending.has_value());
    CHECK_FALSE(*pending);

    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    auto live = mgr.ticket_is_live(*id);
    REQUIRE(live.has_value());
    CHECK(*live);

    backdate(mgr_bundle.pool(), *id, "reviewed_at", 6 * 24 * 3600);
    CHECK(*mgr.ticket_is_live(*id)); // inside the window
    backdate(mgr_bundle.pool(), *id, "reviewed_at", 2 * 24 * 3600); // now 8d old
    CHECK_FALSE(*mgr.ticket_is_live(*id));

    // Agrees with consume_ticket on the same row (the point of sharing it).
    auto refused = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!refused.has_value());
    CHECK(refused.error().kind == ConsumeFailure::kExpired);

    // Absent id: not live, not an error. Consumed ticket: not live.
    auto absent = mgr.ticket_is_live("no-such-id");
    REQUIRE(absent.has_value());
    CHECK_FALSE(*absent);
    auto used = mgr.submit("mcp.delete_tag", "operator1", "{ }", "", ApprovalOrigin::kMcp);
    REQUIRE(used.has_value());
    REQUIRE(mgr.approve(*used, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*used, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    CHECK_FALSE(*mgr.ticket_is_live(*used));
}

TEST_CASE("ApprovalManager: an unconsumable, non-expired ticket is still kNotConsumable, not "
          "kExpired",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    // Still pending: not approved, not expired.
    auto pending = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!pending.has_value());
    CHECK(pending.error().kind == ConsumeFailure::kNotConsumable);
    // Replay of a consumed one: also not expired, even when old (consumed rows are history).
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    backdate(mgr_bundle.pool(), *id, "reviewed_at", k8Days);
    auto replay = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!replay.has_value());
    CHECK(replay.error().kind == ConsumeFailure::kNotConsumable);
}

TEST_CASE("ApprovalManager: consumed tickets are history, never expired",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    backdate(mgr_bundle.pool(), *id, "reviewed_at", k8Days);

    REQUIRE(mgr.submit("def-new", "operator1", "scope", "", ApprovalOrigin::kInstruction)
                .has_value()); // triggers the sweep

    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->status == "approved");        // untouched — it is evidence, not a capability
    CHECK(row->consumed_by == "operator1");  // trail intact
}

// ── Mint-surface origin + the redemption guard (#2442) ─────────────────────
// The MCP recall matches a ticket on (definition_id, scope_expression) and
// does not bind the submitter, so a ticket minted elsewhere under an `mcp.`
// definition id is a ticket the MCP gate would otherwise accept. The refusal
// lives at REDEMPTION, keyed on the recorded origin — minting is a legitimate
// act, redeeming on a foreign surface is not. These cases are the tether on
// that: they are what stops the guard being dropped or narrowed unnoticed.

TEST_CASE("ApprovalManager: a ticket minted by a declared non-MCP surface cannot be redeemed",
          "[pg][approval_manager][approval][security]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // The REST instruction gate: definition id caller-influenced, scope
    // expression caller-supplied verbatim. The mint SUCCEEDS — refusing it here
    // is what stranded pre-existing operator content, and is deliberately gone.
    auto forged = mgr.submit("mcp.quarantine_device", "attacker", "{\"agent_id\":\"a1\"}", "",
                             ApprovalOrigin::kInstruction);
    REQUIRE(forged.has_value());
    REQUIRE(mgr.approve(*forged, "admin1", "").has_value());

    // The redemption is where it dies. This is the MCP recall's call shape.
    auto redeemed = mgr.consume_ticket(*forged, "attacker", ApprovalOrigin::kMcp, {});
    REQUIRE(!redeemed.has_value());

    // And the ticket is UNTOUCHED — a refused forgery must not burn it.
    auto row = mgr.get(*forged);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at == 0);
    CHECK(row->consumed_by.empty());
    CHECK(row->status == "approved");

    // Same for the scheduler surface.
    auto sched = mgr.submit("mcp.delete_tag", "attacker", "{}", "sched-1",
                            ApprovalOrigin::kSchedule);
    REQUIRE(sched.has_value());
    REQUIRE(mgr.approve(*sched, "admin1", "").has_value());
    CHECK(!mgr.consume_ticket(*sched, "attacker", ApprovalOrigin::kMcp, {}).has_value());
    CHECK(mgr.get(*sched)->consumed_at == 0);
}

TEST_CASE("ApprovalManager: the redemption refusal is a distinct kind but not a distinct message",
          "[pg][approval_manager][approval][security]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto forged = mgr.submit("mcp.quarantine_device", "attacker", "{}", "",
                             ApprovalOrigin::kInstruction);
    REQUIRE(forged.has_value());
    REQUIRE(mgr.approve(*forged, "admin1", "").has_value());

    auto denied = mgr.consume_ticket(*forged, "attacker", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    // The KIND separates a forgery attempt from a replay, so the log and any
    // future audit row can tell them apart.
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin);

    // The MESSAGE deliberately does not. A spent ordinary ticket and a refused
    // forgery must read identically to a remote caller, or the recall becomes an
    // oracle for which definition ids exist and which surface minted them.
    auto spent = mgr.submit("inventory.audit", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(spent.has_value());
    REQUIRE(mgr.approve(*spent, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*spent, "operator1", ApprovalOrigin::kMcp, {}).has_value()); // first use succeeds
    auto replay = mgr.consume_ticket(*spent, "operator1", ApprovalOrigin::kMcp, {});    // second does not
    REQUIRE(!replay.has_value());
    CHECK(replay.error().kind == ConsumeFailure::kNotConsumable);
    CHECK(denied.error().message == replay.error().message);
}

TEST_CASE("ApprovalManager: an MCP-minted ticket under the reserved prefix still redeems",
          "[pg][approval_manager][approval][security]") {
    // The positive control. Without it, a guard that refused EVERYTHING would
    // pass every assertion above.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto declared = mgr.submit("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}", "",
                               ApprovalOrigin::kMcp);
    REQUIRE(declared.has_value());
    REQUIRE(mgr.approve(*declared, "admin1", "").has_value());
    CHECK(mgr.consume_ticket(*declared, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    CHECK(mgr.get(*declared)->consumed_at != 0);

    // The undeclared mint used to be what the frozen MCP gate actually did,
    // and had to still redeem or the guard broke the live MCP flow. #2442's
    // closing half removed that carve-out (mcp_server.cpp now always declares
    // kMcp), so an undeclared submit is no longer a live production path —
    // see "an undeclared submit still records kUnspecified, and it is refused
    // at redemption" above for the negative coverage that replaced this.
}

TEST_CASE("ApprovalManager: an ordinary non-MCP ticket is refused at redemption too",
          "[pg][approval_manager][approval][security]") {
    // The guard is keyed on ORIGIN, not on the `mcp.` id prefix — so a REST-
    // minted ticket for an ordinary definition is equally unredeemable through
    // the recall. This is the property that survives the MCP mint changing how
    // it builds its ids, which the prefix rule did not. It costs nothing: no
    // legitimate flow redeems a REST-minted ticket here (the REST gate matches
    // its own approvals by field comparison, it does not call consume_ticket).
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto rest = mgr.submit("inventory.audit", "operator1", "{}", "", ApprovalOrigin::kInstruction);
    REQUIRE(rest.has_value());
    REQUIRE(mgr.approve(*rest, "admin1", "").has_value());
    auto denied = mgr.consume_ticket(*rest, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(mgr.get(*rest)->consumed_at == 0);
}

// ── Submitter binding (#2442) ───────────────────────────────────────────────
// An approval id is a bearer capability, and a Viewer holding `Approval:Read`
// can list another operator's ticket id via GET /api/approvals (the id is
// returned in full, unredacted). The recall must not be redeemable by anyone
// but the principal it was granted to, even when the origin is correctly MCP.
// Checked in the SAME store read as the origin check above, not a new one.

TEST_CASE("ApprovalManager: a ticket recalls for the principal it was submitted by",
          "[pg][approval_manager][approval][security]") {
    // The positive control. Without it, a guard that refused EVERYTHING would
    // pass every negative assertion below.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    CHECK(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    CHECK(mgr.get(*id)->consumed_by == "operator1");
}

TEST_CASE("ApprovalManager: a ticket recalled by a different principal is refused, "
          "even with the correct origin",
          "[pg][approval_manager][approval][security]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // Correctly MCP-declared, so this isolates the submitter check from the
    // origin check above it in the same block.
    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // The scenario this closes: operator2 read operator1's ticket id off
    // GET /api/approvals (Approval:Read, seeded to Viewer) and also holds the
    // target tool's own RBAC permission.
    auto redeemed = mgr.consume_ticket(*id, "operator2", ApprovalOrigin::kMcp, {});
    REQUIRE(!redeemed.has_value());
    CHECK(redeemed.error().kind == ConsumeFailure::kForeignSubmitter);
    // Same message as every other "not consumable" outcome — see
    // kNotConsumableMessage's anti-oracle doc comment. Reusing the ORIGIN
    // test's sibling assertion below pins this identically.
    CHECK(redeemed.error().message == kNotConsumableMessage);

    // Untouched — a refused forgery must not burn a live human-approved
    // capability the rightful submitter can still redeem.
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at == 0);
    CHECK(row->consumed_by.empty());
    CHECK(row->status == "approved");
}

TEST_CASE("ApprovalManager: the foreign-submitter refusal is a distinct kind but not a "
          "distinct message",
          "[pg][approval_manager][approval][security]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    auto denied = mgr.consume_ticket(*id, "operator2", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignSubmitter);

    auto spent = mgr.submit("mcp.quarantine_device", "operator3", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(spent.has_value());
    REQUIRE(mgr.approve(*spent, "admin1", "").has_value());
    REQUIRE(mgr.consume_ticket(*spent, "operator3", ApprovalOrigin::kMcp, {}).has_value()); // first use succeeds
    auto replay = mgr.consume_ticket(*spent, "operator3", ApprovalOrigin::kMcp, {});        // second does not
    REQUIRE(!replay.has_value());
    CHECK(replay.error().kind == ConsumeFailure::kNotConsumable);
    CHECK(denied.error().message == replay.error().message);
}

TEST_CASE("ApprovalManager: a ticket wrong on BOTH origin and submitter reports "
          "kForeignOrigin, the more specific fact",
          "[pg][approval_manager][approval][security]") {
    // The origin check runs first in the shared binding block, so it wins
    // when both are true — pinned here rather than left as a claim in a
    // comment. Not a security-relevant choice (both kinds are refused
    // identically to the caller; this only affects which audit token is
    // written), but a future reordering that silently flips it should fail a
    // test, not just a review.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // Declared non-MCP surface AND a different submitter than the one
    // recalling it — wrong on both axes at once.
    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}", "",
                         ApprovalOrigin::kInstruction);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    auto denied = mgr.consume_ticket(*id, "operator2", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(denied.error().message == kNotConsumableMessage);
    CHECK(mgr.get(*id)->consumed_at == 0); // untouched either way
}

TEST_CASE("ApprovalManager: a store fault AT the binding check masks a foreign-submitter "
          "ticket's kind — until the fault clears",
          "[pg][approval_manager][approval][security]") {
    // Sibling to the origin-check chaos test below (#2786 arm 1), same
    // mechanism, ported to Postgres (ADR-0065): a second raw connection holds
    // an ACCESS EXCLUSIVE table lock, and the store's own pool is built with
    // a short `lock_timeout_ms` so its blocked read fails with a real,
    // deterministic SQLSTATE 55P03 (lock_not_available) rather than hanging
    // (the `test_engine_principal_store.cpp` #2456 precedent for this
    // technique — a real non-42 SQLSTATE with no sleep/retry loop needed).
    // This time the origin is correctly kMcp and only the submitter is
    // wrong, isolating that the flag and the eventual kForeignSubmitter kind
    // both survive sharing the read with the origin check.
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::approval_manager_pg_template);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    ApprovalManager mgr{pool};
    REQUIRE(mgr.is_open());

    auto id = mgr.submit("mcp.quarantine_device", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE approval_manager.approvals IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto faulted = mgr.consume_ticket(*id, "operator2", ApprovalOrigin::kMcp, {});
    REQUIRE(!faulted.has_value());
    CHECK(faulted.error().kind == ConsumeFailure::kStoreError);
    CHECK(faulted.error().sqlstate == "55P03");
    CHECK(faulted.error().binding_check_unevaluated);

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    locker.reset();

    CHECK(mgr.get(*id)->consumed_at == 0); // untouched

    auto cleared = mgr.consume_ticket(*id, "operator2", ApprovalOrigin::kMcp, {});
    REQUIRE(!cleared.has_value());
    CHECK(cleared.error().kind == ConsumeFailure::kForeignSubmitter);
    CHECK(!cleared.error().binding_check_unevaluated);
    CHECK(mgr.get(*id)->consumed_at == 0);

    // And the rightful submitter can still redeem it — the fault and the
    // forged recall attempt did not burn the ticket.
    CHECK(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
}

TEST_CASE("ApprovalManager: an empty precondition consumes with no precondition supplied",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    REQUIRE(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {}).has_value());
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_by == "operator1");
}

TEST_CASE("ApprovalManager: a missing principal fails closed on the recheck path too",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kUnspecified);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    bool ran = false;
    auto consumed = mgr.consume_ticket(*id, "",
                                       ApprovalOrigin::kMcp,
                                       [&ran](const Approval&) -> std::expected<void, std::string> {
                                           ran = true;
                                           return {};
                                       });
    REQUIRE(!consumed.has_value());
    CHECK(consumed.error().kind == ConsumeFailure::kStoreError);
    CHECK(!ran); // argument validation precedes any callback
    auto row = mgr.get(*id);
    REQUIRE(row.has_value());
    CHECK(row->consumed_at == 0);
}

TEST_CASE("ApprovalManager: a store failure is not reported as spent in the message either",
          "[pg][approval_manager][approval]") {
    // The case above pins the KIND on a store failure. This pins the MESSAGE.
    // The kind is what drives the branch: the sole production caller is the MCP
    // recall (grep `consume_ticket(` in server/core/src — one production hit),
    // and it reads `.kind` four times and `.message` never. The message is pinned anyway because it is the field a future
    // caller would surface to a human, and a store failure described as a spent
    // ticket is the wrong thing to tell them — but do not read this test as
    // evidence that anything reads it today.
    //
    // This used to test a two-argument overload that returned the message alone
    // and discarded the kind. That overload was removed (adversarial review,
    // K3/CDX-P2-003) because a future caller picking it would have lost the
    // cross-surface distinction #2442 added. The property it protected is kept
    // here against the typed error.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kUnspecified);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res =
            pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto flat = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!flat.has_value());
    // The property that matters is the negative: it must NOT read as spent, or
    // an operator is told to discard a live human-approved capability. (The
    // dropped-table query fails inside get_checked's own read, so the text is
    // "read failed: ..." — still kStoreError either way.)
    CHECK(flat.error().message.find("not consumable") == std::string::npos);
    CHECK(flat.error().message.find("already used") == std::string::npos);
    CHECK(flat.error().message.find("failed") != std::string::npos);

    // And the kind agrees with the message.
    CHECK(flat.error().kind == ConsumeFailure::kStoreError);
}

TEST_CASE("ApprovalManager: a file search job ticket is unbound and redeemable only as its own surface",
          "[pg][approval_manager][approval][security]") {
    // The pure predicates: a concrete surface, equal to itself and to no other.
    CHECK(origin_redeemable_as(ApprovalOrigin::kFileSearchJob, ApprovalOrigin::kFileSearchJob));
    for (const auto other : {ApprovalOrigin::kInstruction, ApprovalOrigin::kSchedule,
                             ApprovalOrigin::kMcp, ApprovalOrigin::kGuardianDeploy,
                             ApprovalOrigin::kUnspecified, ApprovalOrigin::kUnrecognised}) {
        CHECK_FALSE(origin_redeemable_as(ApprovalOrigin::kFileSearchJob, other));
        CHECK_FALSE(origin_redeemable_as(other, ApprovalOrigin::kFileSearchJob));
    }
    CHECK_FALSE(requires_bound_request(ApprovalOrigin::kFileSearchJob));

    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto id = mgr.submit("file_search_job.create", "operator1", "subject", "",
                         ApprovalOrigin::kFileSearchJob);
    REQUIRE(id.has_value());
    CHECK(mgr.get(*id)->origin == ApprovalOrigin::kFileSearchJob);
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    // Another surface's redemption is refused and consumes nothing; its own surface redeems it.
    auto foreign = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE_FALSE(foreign.has_value());
    CHECK(foreign.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(mgr.get(*id)->consumed_at == 0);
    CHECK(mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kFileSearchJob, {}).has_value());
    CHECK(mgr.get(*id)->consumed_at != 0);
}

TEST_CASE("ApprovalManager: an unrecognised origin column value is refused, not exempted",
          "[pg][approval_manager][approval][security]") {
    // The decode used to fold anything unknown into kUnspecified. At the time
    // #2442 first shipped, kUnspecified was the value that GRANTED redemption,
    // so that fold would have made the composite fail OPEN even though the
    // predicate fails closed. kUnspecified stopped granting once the MCP mint
    // declared kMcp explicitly (#2442's closing half) — kept apart from
    // kUnrecognised regardless, since folding still erases a real evidentiary
    // distinction even though both refuse today.
    CHECK(approval_origin_from_string("") == ApprovalOrigin::kUnspecified);
    CHECK(approval_origin_from_string("mcp") == ApprovalOrigin::kMcp);
    CHECK(approval_origin_from_string("MCP") == ApprovalOrigin::kUnrecognised); // case-sensitive
    CHECK(approval_origin_from_string("nonsense") == ApprovalOrigin::kUnrecognised);
    CHECK_FALSE(origin_redeemable_as(ApprovalOrigin::kUnrecognised, ApprovalOrigin::kMcp));

    // End to end: a row written by a newer binary, read back by this one.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());
    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res = pg::exec_params(
            lease.get(), "UPDATE approval_manager.approvals SET origin = 'future_surface'",
            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto denied = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!denied.has_value());
    CHECK(denied.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(mgr.get(*id)->consumed_at == 0);
}

TEST_CASE("ApprovalManager: find_pending skips a ticket the recall would refuse",
          "[pg][approval_manager][approval][security]") {
    // sec-F-03. The MCP mint dedups on (definition_id, submitted_by,
    // scope_expression). Since the mint-time namespace refusal was removed, a
    // ticket carrying a declared non-MCP surface can occupy that key — and
    // handing it back returns a ticket the MCP recall will refuse as
    // kForeignOrigin. The admin then reviews and approves a request that can
    // never complete, spending a human approval on a dead flow.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto foreign = mgr.submit("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}", "",
                              ApprovalOrigin::kInstruction);
    REQUIRE(foreign.has_value());

    // Same dedup key, and the row really is there and really is pending —
    // otherwise this asserts nothing.
    REQUIRE(mgr.get(*foreign)->status == "pending");
    REQUIRE(mgr.get(*foreign)->origin == ApprovalOrigin::kInstruction);

    CHECK(!mgr.find_pending("mcp.quarantine_device", "operator1", "{\"agent_id\":\"a1\"}")
               .has_value());
}

TEST_CASE("ApprovalManager: find_pending walks past a foreign ticket to a usable one",
          "[pg][approval_manager][approval][security]") {
    // The filter must WALK, not just reject the newest. An older MCP-origin
    // ticket under the same key is a perfectly good dedup hit; skipping it
    // mints a duplicate and re-opens the flooding this dedup exists to bound.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto usable = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(usable.has_value());
    backdate(mgr_bundle.pool(), *usable, "submitted_at", 60); // older, so the foreign one sorts first

    auto foreign = mgr.submit("mcp.delete_tag", "operator1", "{}", "",
                              ApprovalOrigin::kInstruction);
    REQUIRE(foreign.has_value());

    auto found = mgr.find_pending("mcp.delete_tag", "operator1", "{}");
    REQUIRE(found.has_value());
    CHECK(found->id == *usable); // NOT the newer foreign one
    CHECK(found->origin == ApprovalOrigin::kMcp);
}

// "migration v7 reaches a store already at v5" is DELETED, not ported — same
// reason as the other two SQLite migration-ladder tests above: ADR-0065's
// single PG v1 DDL has no v5-vs-fresh distinction to reach a population
// through. The DECODE-side property (an undeclared/unrecognised origin
// refuses, a declared one doesn't) is pinned directly by "a pre-v5 ticket
// cannot be redeemed" and "an unrecognised origin column value is refused,
// not exempted" elsewhere in this file — those exercise the same code path
// this test exercised through a migration-shaped fixture.

TEST_CASE("consume_denial_reason: every kind maps to its own audit token",
          "[approval_manager][approval][security]") {
    // The audit taxonomy had NO regression barrier: a governance reviewer
    // swapped the "foreign_origin" and "not_consumable" tokens and the entire
    // suite stayed green. The -Wswitch pragma guards a MISSING arm; it cannot
    // see a WRONG one, and a swap is exactly that.
    //
    // This matters because the tokens are the whole deliverable of the audit
    // change: a cross-surface forgery attempt must not be recorded identically
    // to a benign replay. Swapping them silently restores the defect.
    CHECK(std::string(consume_denial_reason(ConsumeFailure::kForeignOrigin)) == "foreign_origin");
    CHECK(std::string(consume_denial_reason(ConsumeFailure::kNotConsumable)) == "not_consumable");
    CHECK(std::string(consume_denial_reason(ConsumeFailure::kStoreError)) == "store_error");
    CHECK(std::string(consume_denial_reason(ConsumeFailure::kPrecondition)) == "precondition");
    CHECK(std::string(consume_denial_reason(ConsumeFailure::kForeignSubmitter)) ==
          "foreign_submitter");

    // Distinctness is the property, stated separately from the exact spellings
    // so a rename stays cheap while a collision stays caught.
    const std::array<const char*, 5> tokens{
        consume_denial_reason(ConsumeFailure::kForeignOrigin),
        consume_denial_reason(ConsumeFailure::kNotConsumable),
        consume_denial_reason(ConsumeFailure::kStoreError),
        consume_denial_reason(ConsumeFailure::kPrecondition),
        consume_denial_reason(ConsumeFailure::kForeignSubmitter),
    };
    for (size_t i = 0; i < tokens.size(); ++i)
        for (size_t j = i + 1; j < tokens.size(); ++j)
            CHECK(std::string(tokens[i]) != std::string(tokens[j]));
}

// ── is_permanent_pg_error (ADR-0065 port of #2786 "PR 1c") ──────────────────

static_assert(yuzu::server::is_permanent_pg_error("42P01")); // undefined_table
static_assert(yuzu::server::is_permanent_pg_error("42501")); // insufficient_privilege
static_assert(yuzu::server::is_permanent_pg_error("XX001")); // data_corrupted
static_assert(yuzu::server::is_permanent_pg_error("XX002")); // index_corrupted
static_assert(yuzu::server::is_permanent_pg_error("53100")); // disk_full
static_assert(yuzu::server::is_permanent_pg_error("25006")); // read_only_sql_transaction

static_assert(!yuzu::server::is_permanent_pg_error("55P03")); // lock_not_available
static_assert(!yuzu::server::is_permanent_pg_error("40001")); // serialization_failure
static_assert(!yuzu::server::is_permanent_pg_error("40P01")); // deadlock_detected
static_assert(!yuzu::server::is_permanent_pg_error("57014")); // query_canceled
static_assert(!yuzu::server::is_permanent_pg_error("08006")); // connection_failure
static_assert(!yuzu::server::is_permanent_pg_error("P0001")); // raise_exception
static_assert(!yuzu::server::is_permanent_pg_error("")); // not a Postgres fault

// ── #2786 arm 1: the origin check's own fault must not mask a forgery ──────

TEST_CASE("ApprovalManager: a genuinely transient fault at the origin check is flagged, "
          "and the forgery signal fires once it clears",
          "[pg][approval_manager][approval][security]") {
    // CH-5 (governance Gate 5 chaos design), ported to Postgres (ADR-0065):
    // fault-inject the origin check's SELECT with a real, deterministic
    // SQLSTATE 55P03 (see the submitter-chaos test above for the technique),
    // on a NON-MCP-origin ticket, and confirm the flag/sqlstate ride along,
    // and that redemption still correctly reports kForeignOrigin once the
    // fault clears.
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::approval_manager_pg_template);
    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2, .lock_timeout_ms = 100}};
    REQUIRE(pool.valid());
    ApprovalManager mgr{pool};
    REQUIRE(mgr.is_open());

    auto forged = mgr.submit("mcp.quarantine_device", "attacker", "{}", "",
                             ApprovalOrigin::kInstruction);
    REQUIRE(forged.has_value());
    REQUIRE(mgr.approve(*forged, "admin1", "").has_value());

    // A second raw connection holds an ACCESS EXCLUSIVE table lock, so the
    // pooled connection's read inside consume_ticket's origin+submitter
    // binding check blocks and times out deterministically at 100ms.
    pg::PgConn locker{PQconnectdb(db.dsn().c_str())};
    REQUIRE(PQstatus(locker.get()) == CONNECTION_OK);
    REQUIRE(pg::exec_params(locker.get(), "BEGIN", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    REQUIRE(pg::exec_params(locker.get(),
                            "LOCK TABLE approval_manager.approvals IN ACCESS EXCLUSIVE MODE",
                            std::vector<std::string>{})
                .status() == PGRES_COMMAND_OK);

    auto faulted = mgr.consume_ticket(*forged, "attacker", ApprovalOrigin::kMcp, {});
    REQUIRE(!faulted.has_value());
    CHECK(faulted.error().kind == ConsumeFailure::kStoreError);
    CHECK(faulted.error().sqlstate == "55P03");
    CHECK(faulted.error().binding_check_unevaluated);
    CHECK(!yuzu::server::is_permanent_pg_error(faulted.error().sqlstate));
    // Cannot check "untouched" here: `locker` still holds the exclusive lock,
    // so a read would fault identically to the write above. Checked below,
    // once the lock releases.

    REQUIRE(pg::exec_params(locker.get(), "ROLLBACK", std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
    locker.reset();

    // Untouched: the fault must not have burned the ticket.
    CHECK(mgr.get(*forged)->consumed_at == 0);

    // Once the fault clears, the forgery signal is NOT lost: the same ticket
    // now correctly reports kForeignOrigin, not a repeat of kStoreError.
    auto cleared = mgr.consume_ticket(*forged, "attacker", ApprovalOrigin::kMcp, {});
    REQUIRE(!cleared.has_value());
    CHECK(cleared.error().kind == ConsumeFailure::kForeignOrigin);
    CHECK(!cleared.error().binding_check_unevaluated);
    CHECK(mgr.get(*forged)->consumed_at == 0);
}

TEST_CASE("ApprovalManager: a CAS-step fault after a passing binding check does NOT flag "
          "the binding as unevaluated",
          "[pg][approval_manager][approval][security]") {
    // Negative control: binding_check_unevaluated must be scoped to the
    // origin+submitter binding check's own read, not to "consume_ticket
    // failed for any store reason". A fault that hits only the consuming
    // UPDATE, after the binding check already passed, must not trip the
    // masked-denial signal. Ported to Postgres (ADR-0065) via a real
    // BEFORE UPDATE trigger — the direct analogue of the SQLite
    // `RAISE(ABORT, ...)` trigger this replaces, and unlike the two chaos
    // tests above, works regardless of which connection issues the UPDATE
    // (a trigger fires for every writer, not just one blocked on a lock).
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("mcp.delete_tag", "operator1", "{}", "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "").has_value());

    {
        // PQexecParams (what pg::exec_params wraps) accepts exactly ONE SQL
        // command per call, unlike PQexec — two statements each.
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult fn = pg::exec_params(
            lease.get(),
            "CREATE OR REPLACE FUNCTION approval_manager.block_update() RETURNS trigger AS $$ "
            "BEGIN RAISE EXCEPTION 'fault injected'; END; $$ LANGUAGE plpgsql",
            std::vector<std::string>{});
        REQUIRE(fn.status() == PGRES_COMMAND_OK);
        pg::PgResult trig = pg::exec_params(
            lease.get(),
            "CREATE TRIGGER approvals_block_update BEFORE UPDATE ON approval_manager.approvals "
            "FOR EACH ROW EXECUTE FUNCTION approval_manager.block_update()",
            std::vector<std::string>{});
        REQUIRE(trig.status() == PGRES_COMMAND_OK);
    }

    auto faulted = mgr.consume_ticket(*id, "operator1", ApprovalOrigin::kMcp, {});
    REQUIRE(!faulted.has_value());
    CHECK(faulted.error().kind == ConsumeFailure::kStoreError);
    CHECK(!faulted.error().sqlstate.empty());
    CHECK(faulted.error().sqlstate == "P0001"); // plpgsql RAISE EXCEPTION
    CHECK(!faulted.error().binding_check_unevaluated); // binding check passed before the CAS ran
    CHECK(mgr.get(*id)->consumed_at == 0);
}

// ── approval_store_error_body (#2786) ───────────────────────────────────────
// The branch these pin had ZERO coverage in either direction: a governance
// reviewer deleted it wholesale once and no assertion moved, which is how a
// permanent failure shipped telling the caller to "retry this call unchanged"
// forever, with an audit row written per attempt.

namespace {
// #2880 review F1 (fjarvis/Codex/Kimi panel, reproduced on GCC): the concept
// used to declare its operand as non-const `A4Error a4_error`, but
// `approval_store_error_body` invokes it through `const A4Error&`. A
// mutable-only callable satisfied the concept and then failed deep inside
// template instantiation - exactly the failure mode the concept exists to
// avoid at the declaration instead. Pin both directions: a const-callable
// type still satisfies the concept, and a mutable-only-call-operator type
// does not.
struct ConstCallableProbe {
    std::string operator()(int, std::string_view, std::string_view, long = -1,
                           std::string_view = {}) const {
        return "body";
    }
};
static_assert(yuzu::server::mcp::ApprovalA4Error<ConstCallableProbe>);

struct MutableOnlyProbe {
    std::string operator()(int, std::string_view, std::string_view, long = -1,
                           std::string_view = {}) {
        return "body";
    }
};
static_assert(!yuzu::server::mcp::ApprovalA4Error<MutableOnlyProbe>);
} // namespace

TEST_CASE("approval_store_error_body: a permanent failure is not described as temporary",
          "[approval_manager][approval][security]") {
    // A store that never opened, ported to Postgres (ADR-0065): an
    // unreachable port fails construction's own connect attempt
    // deterministically (test_engine_principal_store.cpp's #2456 precedent)
    // — no live database needed, so this test carries no [pg] tag.
    pg::PgPool unreachable{{.conninfo = "host=127.0.0.1 port=1 dbname=yuzu connect_timeout=1",
                            .size = 1,
                            .connect_timeout_s = 1}};
    REQUIRE(unreachable.valid()); // conninfo parses; the host is just unreachable
    ApprovalManager closed(unreachable);
    REQUIRE(!closed.is_open());

    int seen_code = 0;
    std::string seen_message, seen_remediation;
    long seen_retry = -7; // sentinel distinct from the production default (-1)
    auto probe = [&](int code, std::string_view message, std::string_view remediation = {},
                     long retry_after_ms = -1, std::string_view = {}) {
        seen_code = code;
        seen_message = std::string(message);
        seen_remediation = std::string(remediation);
        seen_retry = retry_after_ms;
        return std::string("body");
    };

    (void)yuzu::server::mcp::approval_store_error_body(closed, probe, /*sqlstate=*/"");

    CHECK(seen_code == yuzu::server::mcp::kInternalError);
    CHECK(seen_message.find("temporarily") == std::string::npos);
    CHECK(seen_remediation.find("retry this call unchanged") == std::string::npos);
    // -1 is the production a4_error default, which the caller's envelope
    // serialises as JSON `null` (present in the body, not a missing key) -
    // this file's encoding for "not retryable". A concrete value here is an
    // instruction to loop on a condition that never clears.
    CHECK(seen_retry == -1);
}

TEST_CASE("approval_store_error_body: an OPEN store failing permanently is also not "
          "described as temporary",
          "[pg][approval_manager][approval][security]") {
    // ADR-0065 port of #2786 "PR 1c": the store handle itself is fine, but a
    // read against it is failing in a way an unchanged retry cannot clear.
    // Same permanent body as a never-opened store — see
    // mcp_approval_error.hpp's discriminator.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& open = *mgr_bundle;
    REQUIRE(open.is_open());

    int seen_code = 0;
    std::string seen_message, seen_remediation;
    long seen_retry = -7;
    auto probe = [&](int code, std::string_view message, std::string_view remediation = {},
                     long retry_after_ms = -1, std::string_view = {}) {
        seen_code = code;
        seen_message = std::string(message);
        seen_remediation = std::string(remediation);
        seen_retry = retry_after_ms;
        return std::string("body");
    };

    (void)yuzu::server::mcp::approval_store_error_body(open, probe, "42P01");

    CHECK(seen_code == yuzu::server::mcp::kInternalError);
    CHECK(seen_message.find("temporarily") == std::string::npos);
    CHECK(seen_remediation.find("retry this call unchanged") == std::string::npos);
    CHECK(seen_retry == -1);
}

TEST_CASE("approval_store_error_body: a transient failure carries a machine-readable retry",
          "[pg][approval_manager][approval][security]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& open = *mgr_bundle;
    REQUIRE(open.is_open());

    std::string seen_message, seen_remediation;
    long seen_retry = -1;
    auto probe = [&](int, std::string_view message, std::string_view remediation = {},
                     long retry_after_ms = -1, std::string_view = {}) {
        seen_message = std::string(message);
        seen_remediation = std::string(remediation);
        seen_retry = retry_after_ms;
        return std::string("body");
    };

    (void)yuzu::server::mcp::approval_store_error_body(open, probe, /*sqlstate=*/"");

    CHECK(seen_message.find("temporarily") != std::string::npos);
    CHECK(seen_remediation.find("do NOT request a fresh one") != std::string::npos);
    // Invariant A5: the retry directive must be machine metadata, not prose.
    // Pinned EXACT, not `> 0`: a mutant that swaps 5000 for any other
    // positive constant must still be caught (QA-3).
    CHECK(seen_retry == 5000);
}

TEST_CASE("approval_store_error_body: a genuinely transient sqlstate still gets the "
          "retryable arm",
          "[pg][approval_manager][approval][security]") {
    // Negative control for the ADR-0065 port of the #2786 "PR 1c" classifier:
    // a lock-contention SQLSTATE must NOT be swept into the permanent arm
    // alongside the schema-drift/corruption/disk-full/read-only classes.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& open = *mgr_bundle;
    REQUIRE(open.is_open());

    std::string seen_message, seen_remediation;
    long seen_retry = -1;
    auto probe = [&](int, std::string_view message, std::string_view remediation = {},
                     long retry_after_ms = -1, std::string_view = {}) {
        seen_message = std::string(message);
        seen_remediation = std::string(remediation);
        seen_retry = retry_after_ms;
        return std::string("body");
    };

    (void)yuzu::server::mcp::approval_store_error_body(open, probe, "55P03");

    CHECK(seen_message.find("temporarily") != std::string::npos);
    CHECK(seen_retry == 5000);
}

// ── query_checked / pending_count_checked (#2146 A2-R4) ────────────────────
// query()/pending_count() collapse three degraded conditions -- store not
// open, pool-lease timeout, query failure -- into the SAME empty vector / 0
// a genuinely empty store returns. These checked twins must distinguish
// them, mirroring get_checked's own established shape in this class.

TEST_CASE("ApprovalManager: query_checked and pending_count_checked fail closed "
          "when the store never opened",
          "[pg][approval_manager][approval]") {
    YUZU_REQUIRE_PG_MIGRATION_DB(db);

    // Force a migration failure the same way test_schedule_engine.cpp's
    // sibling "not open" test does: pre-seed the store's schema with a
    // conflicting table so PgMigrationRunner cannot apply approval_manager's
    // v1 DDL, leaving is_open() false.
    {
        pg::PgConn conn{PQconnectdb(db.dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult s{PQexec(conn.get(), "CREATE SCHEMA approval_manager")};
        REQUIRE(s.ok());
        pg::PgResult t{PQexec(conn.get(), "CREATE TABLE approval_manager.bogus (x int)")};
        REQUIRE(t.ok());
    }

    pg::PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    REQUIRE(pool.valid());
    ApprovalManager mgr{pool};
    CHECK_FALSE(mgr.is_open());

    // The pre-existing unchecked methods collapse this into empty/0 -- pinned
    // here only as the CONTRAST the checked twins below exist to fix.
    CHECK(mgr.query().empty());
    CHECK(mgr.pending_count() == 0);

    auto list_checked = mgr.query_checked();
    REQUIRE_FALSE(list_checked.has_value());
    CHECK(list_checked.error().message.find("not open") != std::string::npos);

    auto count_checked = mgr.pending_count_checked();
    REQUIRE_FALSE(count_checked.has_value());
    CHECK(count_checked.error().message.find("not open") != std::string::npos);
}

TEST_CASE("ApprovalManager: query_checked and pending_count_checked report a genuine "
          "query failure, not a false empty result",
          "[pg][approval_manager][approval]") {
    // Same technique as "a store failure during the recheck is not reported
    // as spent" above: drop the table out from under an OPEN store so the
    // next query genuinely fails (PGRES_TUPLES_OK check fails), distinct
    // from the "never migrated" (!open_) case pinned above.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    REQUIRE(mgr.is_open());

    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res =
            pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                            std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }

    auto list_checked = mgr.query_checked();
    REQUIRE_FALSE(list_checked.has_value());
    CHECK(list_checked.error().message.find("read failed") != std::string::npos);
    CHECK(!list_checked.error().sqlstate.empty());

    auto count_checked = mgr.pending_count_checked();
    REQUIRE_FALSE(count_checked.has_value());
    CHECK(count_checked.error().message.find("read failed") != std::string::npos);
    CHECK(!count_checked.error().sqlstate.empty());
}

TEST_CASE("ApprovalManager: pending_count_for_checked fails closed when the store never opened "
          "or a query fails, and counts per submitter otherwise (up8-1)",
          "[pg][approval_manager][approval][up8-1]") {
    SECTION("happy path: per submitter, pending only, empty name is a genuine zero") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        REQUIRE(mgr.submit("d1", "alice", "s1", "", ApprovalOrigin::kInstruction).has_value());
        REQUIRE(mgr.submit("d2", "alice", "s2", "", ApprovalOrigin::kMcp).has_value());
        REQUIRE(mgr.submit("d3", "bob", "s3", "", ApprovalOrigin::kInstruction).has_value());
        auto a = mgr.pending_count_for_checked("alice");
        REQUIRE(a.has_value());
        CHECK(*a == 2); // all origins count: the cap bounds the principal's share of the queue
        auto b = mgr.pending_count_for_checked("bob");
        REQUIRE(b.has_value());
        CHECK(*b == 1);
        auto none = mgr.pending_count_for_checked("carol");
        REQUIRE(none.has_value());
        CHECK(*none == 0);
        auto empty = mgr.pending_count_for_checked("");
        REQUIRE(empty.has_value());
        CHECK(*empty == 0);
    }
    SECTION("a pending row older than the TTL is not counted even before submit's sweep expires it") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        REQUIRE(mgr.submit("d1", "alice", "s1", "", ApprovalOrigin::kInstruction).has_value());
        {
            auto lease = mgr_bundle.pool().acquire();
            REQUIRE(lease);
            // 25 stale rows for alice (aged past the TTL) and one just inside the window: only
            // the unexpired ones may count.
            pg::PgResult res = pg::exec_params(
                lease.get(),
                "INSERT INTO approval_manager.approvals "
                "(id, definition_id, status, submitted_by, submitted_at) "
                "SELECT 'stale-' || gs, 'def-stale', 'pending', 'alice', "
                "extract(epoch from now())::bigint - $1::bigint - 60 "
                "FROM generate_series(1, 25) AS gs",
                std::vector<std::string>{std::to_string(yuzu::server::kApprovalTicketTtlSeconds)});
            REQUIRE(res.status() == PGRES_COMMAND_OK);
            pg::PgResult edge = pg::exec_params(
                lease.get(),
                "INSERT INTO approval_manager.approvals "
                "(id, definition_id, status, submitted_by, submitted_at) "
                "VALUES ('edge-1', 'def-edge', 'pending', 'alice', "
                "extract(epoch from now())::bigint - $1::bigint + 300)",
                std::vector<std::string>{std::to_string(yuzu::server::kApprovalTicketTtlSeconds)});
            REQUIRE(edge.status() == PGRES_COMMAND_OK);
        }
        auto a = mgr.pending_count_for_checked("alice");
        REQUIRE(a.has_value());
        CHECK(*a == 2); // d1 and the row 300 s inside the window; the 25 stale ones do not count
        // The sweep has NOT run (no submit since): the stale rows are still status 'pending'.
        CHECK(mgr.pending_count() == 27);
    }
    SECTION("a query failure is an error") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        REQUIRE(mgr.is_open());
        {
            auto lease = mgr_bundle.pool().acquire();
            REQUIRE(lease);
            pg::PgResult res = pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                                               std::vector<std::string>{});
            REQUIRE(res.status() == PGRES_COMMAND_OK);
        }
        auto checked = mgr.pending_count_for_checked("alice");
        REQUIRE_FALSE(checked.has_value());
        CHECK(checked.error().message.find("read failed") != std::string::npos);
        CHECK(!checked.error().sqlstate.empty());
    }
}

TEST_CASE("ApprovalManager: pending_count_by_submitter_checked is the fleet count's predicate "
          "narrowed by submitter, with no row cap and a fault kept apart from zero (#4654 C1)",
          "[pg][approval_manager][approval][owner_admission]") {
    SECTION("no row cap, other submitters and decided rows excluded") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        // 101 is past the 100-row list cap.
        yuzu::test::seed_pending_for(mgr_bundle.pool(), "fresh-", "carol", 101, 60);
        yuzu::test::seed_pending_for(mgr_bundle.pool(), "other-", "dave", 3, 60);
        auto decided = mgr.submit("d1", "carol", "s1", "", ApprovalOrigin::kInstruction);
        REQUIRE(decided.has_value());
        REQUIRE(mgr.approve(*decided, "reviewer9", "ok").has_value());

        auto carol = mgr.pending_count_by_submitter_checked("carol");
        REQUIRE(carol.has_value());
        CHECK(*carol == 101);
        auto dave = mgr.pending_count_by_submitter_checked("dave");
        REQUIRE(dave.has_value());
        CHECK(*dave == 3);
        auto none = mgr.pending_count_by_submitter_checked("erin");
        REQUIRE(none.has_value());
        CHECK(*none == 0);
    }
    SECTION("an expired-but-pending row counts, exactly like pending_count_checked") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        yuzu::test::seed_pending_for(mgr_bundle.pool(), "stale-", "carol", 5,
                                     yuzu::server::kApprovalTicketTtlSeconds + 60);
        yuzu::test::seed_pending_for(mgr_bundle.pool(), "fresh-", "carol", 2, 60);
        // No submit has run, so nothing has been swept: all 7 are `pending`.
        auto owner = mgr.pending_count_by_submitter_checked("carol");
        auto fleet = mgr.pending_count_checked();
        REQUIRE(owner.has_value());
        REQUIRE(fleet.has_value());
        CHECK(*owner == 7);
        CHECK(*owner == *fleet);
        // ... and it is NOT the admission-cap count, which excludes the stale rows.
        auto cap = mgr.pending_count_for_checked("carol");
        REQUIRE(cap.has_value());
        CHECK(*cap == 2);
    }
    SECTION("an empty submitter is an error, never the fleet count") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        REQUIRE(mgr.submit("d1", "alice", "s1", "", ApprovalOrigin::kInstruction).has_value());
        auto empty = mgr.pending_count_by_submitter_checked("");
        REQUIRE_FALSE(empty.has_value());
    }
    SECTION("a query failure is an error") {
        yuzu::test::ApprovalManagerPg mgr_bundle;
        ApprovalManager& mgr = *mgr_bundle;
        REQUIRE(mgr.is_open());
        {
            auto lease = mgr_bundle.pool().acquire();
            REQUIRE(lease);
            pg::PgResult res = pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                                               std::vector<std::string>{});
            REQUIRE(res.status() == PGRES_COMMAND_OK);
        }
        auto checked = mgr.pending_count_by_submitter_checked("alice");
        REQUIRE_FALSE(checked.has_value());
        CHECK(checked.error().message.find("read failed") != std::string::npos);
        CHECK(!checked.error().sqlstate.empty());
    }
}

TEST_CASE("ApprovalManager: submit_typed reports a full queue as kQueueFull and a good submit as "
          "an id; submit() keeps its message-only shape",
          "[pg][approval_manager][approval][queue-full]") {
    yuzu::test::ApprovalManagerPg bundle;
    ApprovalManager& mgr = *bundle;
    auto ok = mgr.submit_typed("d-ok", "alice", "s", "", ApprovalOrigin::kMcp);
    REQUIRE(ok.has_value());
    // A surface that binds a request cannot be minted unbound, typed as an invalid request.
    auto bound = mgr.submit_typed("d-b", "alice", "s", "", ApprovalOrigin::kGuardianDeploy);
    REQUIRE_FALSE(bound.has_value());
    CHECK(bound.error().kind == SubmitFailure::kInvalidRequest);

    yuzu::test::seed_pending(bundle.pool(), "qf-", ApprovalManager::kMaxPendingApprovals,
                             /*age_seconds=*/60);
    auto full = mgr.submit_typed("d-full", "alice", "s2", "", ApprovalOrigin::kInstruction);
    REQUIRE_FALSE(full.has_value());
    CHECK(full.error().kind == SubmitFailure::kQueueFull);
    auto legacy = mgr.submit("d-full2", "alice", "s3", "", ApprovalOrigin::kInstruction);
    REQUIRE_FALSE(legacy.has_value());
    CHECK(legacy.error().find("queue is full") != std::string::npos);
}

TEST_CASE("ApprovalManager: query_checked happy path matches query()'s fields",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    auto id = mgr.submit("def-checked", "operator1", "scope-1", "", ApprovalOrigin::kInstruction);
    REQUIRE(id.has_value());

    auto list_checked = mgr.query_checked();
    REQUIRE(list_checked.has_value());
    REQUIRE(list_checked->approvals.size() == 1);
    CHECK(list_checked->approvals[0].id == *id);
    CHECK(list_checked->approvals[0].definition_id == "def-checked");
    CHECK_FALSE(list_checked->truncated);

    auto count_checked = mgr.pending_count_checked();
    REQUIRE(count_checked.has_value());
    CHECK(*count_checked == 1);
}

TEST_CASE("ApprovalManager: query_checked at exactly the list cap is not misreported "
          "as truncated (#2146 A2-R4 boundary)",
          "[pg][approval_manager][approval]") {
    // Mirrors ScheduleEngine::query_schedules_checked's identical boundary
    // test (test_schedule_engine.cpp) -- the query-one-past-the-cap
    // technique must not false-positive when the true count is EXACTLY the
    // cap. seed_pending bypasses submit()'s own 1000-row cap so this stays a
    // fast bulk INSERT.
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    yuzu::test::seed_pending(mgr_bundle.pool(), "cap-", 100, /*age_seconds=*/60);

    auto list_checked = mgr.query_checked();
    REQUIRE(list_checked.has_value());
    CHECK(list_checked->approvals.size() == 100);
    CHECK_FALSE(list_checked->truncated);
}

TEST_CASE("ApprovalManager: query_checked truncates and flags a queue one over "
          "the list cap (#2146 A2-R4 boundary)",
          "[pg][approval_manager][approval]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    yuzu::test::seed_pending(mgr_bundle.pool(), "cap-", 101, /*age_seconds=*/60);

    auto list_checked = mgr.query_checked();
    REQUIRE(list_checked.has_value());
    CHECK(list_checked->approvals.size() == 100);
    CHECK(list_checked->truncated);
}

// ── covers_continuation: the store half of "one approval covers a whole multi-slice read" ──────
// (approval_continuation.hpp). A ticket the caller already spent keeps covering later slices of the
// same search for a bounded window, and for nothing else. ONE read-only SELECT, so every condition is
// pinned against a real row: the answer is true for exactly one shape of row.

namespace {
constexpr const char* kCoverDefinition = "mcp.execute_instruction";
constexpr const char* kCoverScope = "continuation=cursor window_s=86400\n{\"action\":\"search\"}";

/// An approved, SPENT, unbound MCP ticket: submitted and consumed by `principal`, reviewed by admin1.
std::string spent_cover_ticket(ApprovalManager& mgr, const std::string& principal = "alice") {
    auto id = mgr.submit(kCoverDefinition, principal, kCoverScope, "", ApprovalOrigin::kMcp);
    REQUIRE(id.has_value());
    REQUIRE(mgr.approve(*id, "admin1", "ok").has_value());
    REQUIRE(mgr.consume_ticket(*id, principal, ApprovalOrigin::kMcp, {}).has_value());
    return *id;
}

/// Overwrite one column of one row directly: `column` is a fixed literal at every call site.
void set_cover_column(pg::PgPool& pool, const std::string& id, const char* column,
                      const std::string& value) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    const auto sql =
        std::string("UPDATE approval_manager.approvals SET ") + column + " = $1 WHERE id = $2";
    pg::PgResult res = pg::exec_params(lease.get(), sql.c_str(), std::vector<std::string>{value, id});
    REQUIRE(res.status() == PGRES_COMMAND_OK);
}

bool covers(const ApprovalManager& mgr, const std::string& id, const std::string& principal = "alice",
            ApprovalOrigin origin = ApprovalOrigin::kMcp,
            const std::string& definition = kCoverDefinition,
            const std::string& scope = kCoverScope) {
    auto r = mgr.covers_continuation(id, principal, origin, definition, scope);
    REQUIRE(r.has_value());
    return *r;
}
} // namespace

TEST_CASE("ApprovalManager: covers_continuation is true only for a ticket the caller already spent, "
          "for the same subject, on the same surface",
          "[pg][approval_manager][approval][continuation]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;

    // Unspent: approved but not yet consumed. The ordinary consume handles the FIRST use; a cover
    // is only for a ticket the first use already spent.
    auto unspent = mgr.submit(kCoverDefinition, "alice", kCoverScope, "", ApprovalOrigin::kMcp);
    REQUIRE(unspent.has_value());
    REQUIRE(mgr.approve(*unspent, "admin1", "ok").has_value());
    CHECK_FALSE(covers(mgr, *unspent));
    // Pending (not even approved) is not covered either.
    auto pending = mgr.submit(kCoverDefinition, "alice", kCoverScope, "", ApprovalOrigin::kMcp);
    REQUIRE(pending.has_value());
    CHECK_FALSE(covers(mgr, *pending));

    // Spent by the caller: the one true case.
    const auto spent = spent_cover_ticket(mgr);
    CHECK(covers(mgr, spent));
    CHECK(covers(mgr, spent)); // a read: asking twice changes nothing
    {
        auto row = mgr.get(spent);
        REQUIRE(row.has_value());
        CHECK(row->consumed_at > 0); // the cover never moved the row
        CHECK(row->consumed_by == "alice");
    }

    // Another principal, even one that knows the id and the subject.
    CHECK_FALSE(covers(mgr, spent, "bob"));
    CHECK_FALSE(covers(mgr, spent, ""));
    // Another subject: a different root, pattern, action or target set changes the scope text.
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kMcp, kCoverDefinition,
                       "continuation=cursor window_s=86400\n{\"action\":\"other\"}"));
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kMcp, kCoverDefinition, ""));
    // Another tool (definition id).
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kMcp, "mcp.execute_bundle"));
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kMcp, ""));
    // Another surface: an instruction-minted ticket never covers an MCP call, and a value that names
    // no concrete surface matches nothing.
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kInstruction));
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kUnspecified));
    CHECK_FALSE(covers(mgr, spent, "alice", ApprovalOrigin::kUnrecognised));
    // An unknown or empty id.
    CHECK_FALSE(covers(mgr, "no-such-ticket"));
    CHECK_FALSE(covers(mgr, ""));
}

TEST_CASE("ApprovalManager: covers_continuation refuses a ticket whose reviewer is its submitter, a "
          "bound ticket, a rejected one, and one outside the window",
          "[pg][approval_manager][approval][continuation]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    auto& pool = mgr_bundle.pool();

    SECTION("reviewer equals submitter") {
        const auto id = spent_cover_ticket(mgr);
        REQUIRE(covers(mgr, id));
        set_cover_column(pool, id, "reviewed_by", "alice");
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("no reviewer on the row") {
        const auto id = spent_cover_ticket(mgr);
        set_cover_column(pool, id, "reviewed_by", "");
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("consumed by someone other than the submitter") {
        const auto id = spent_cover_ticket(mgr);
        set_cover_column(pool, id, "consumed_by", "bob");
        CHECK_FALSE(covers(mgr, id));
        CHECK_FALSE(covers(mgr, id, "bob")); // and bob is not the submitter either
    }
    SECTION("a bound (four-eyes) ticket binds one request and never covers a second") {
        for (const char* column : {"request_json", "request_digest", "excluded_roots"}) {
            const auto id = spent_cover_ticket(mgr);
            REQUIRE(covers(mgr, id));
            set_cover_column(pool, id, column, "x");
            INFO("bound column: " << column);
            CHECK_FALSE(covers(mgr, id));
        }
    }
    SECTION("not approved") {
        const auto id = spent_cover_ticket(mgr);
        set_cover_column(pool, id, "status", "rejected");
        CHECK_FALSE(covers(mgr, id));
        set_cover_column(pool, id, "status", "expired");
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("the window runs from the first use") {
        const auto id = spent_cover_ticket(mgr);
        REQUIRE(covers(mgr, id));
        // Just inside the window: still covered.
        backdate(pool, id, "consumed_at", approval_continuation::kCoverSeconds - 3600);
        CHECK(covers(mgr, id));
        // Past it: not covered, and no error.
        backdate(pool, id, "consumed_at", 2 * 3600);
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("the cover ends with the approval's own lifetime") {
        const auto id = spent_cover_ticket(mgr);
        REQUIRE(covers(mgr, id));
        // First used an hour ago, approved six days ago: inside both windows, still covered.
        backdate(pool, id, "consumed_at", 3600);
        backdate(pool, id, "reviewed_at", 6 * 24 * 3600);
        CHECK(covers(mgr, id));
        // Approved eight days ago: past the 7-day lifetime while the first use is still inside the
        // 24-hour window. Not covered, and no error.
        backdate(pool, id, "reviewed_at", 2 * 24 * 3600);
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("a use dated in the future beyond the slack is not covered") {
        const auto id = spent_cover_ticket(mgr);
        backdate(pool, id, "consumed_at", -3600); // an hour ahead of now
        CHECK_FALSE(covers(mgr, id));
    }
    SECTION("a ticket that was never spent has no first use to measure from") {
        const auto id = spent_cover_ticket(mgr);
        set_cover_column(pool, id, "consumed_at", "0");
        CHECK_FALSE(covers(mgr, id));
    }
}

TEST_CASE("ApprovalManager: covers_continuation reports a store fault as an error, never as false",
          "[pg][approval_manager][approval][continuation]") {
    yuzu::test::ApprovalManagerPg mgr_bundle;
    ApprovalManager& mgr = *mgr_bundle;
    const auto id = spent_cover_ticket(mgr);
    REQUIRE(covers(mgr, id));
    {
        auto lease = mgr_bundle.pool().acquire();
        REQUIRE(lease);
        pg::PgResult res = pg::exec_params(lease.get(), "DROP TABLE approval_manager.approvals",
                                           std::vector<std::string>{});
        REQUIRE(res.status() == PGRES_COMMAND_OK);
    }
    auto r = mgr.covers_continuation(id, "alice", ApprovalOrigin::kMcp, kCoverDefinition,
                                     kCoverScope);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().message.find("read failed") != std::string::npos);
    CHECK_FALSE(r.error().sqlstate.empty());
}
