/**
 * test_agent_service_impl.cpp — coverage for AgentServiceImpl response-path
 * helpers. Closes the gap explicitly deferred at
 * test_workflow_routes.cpp:820 ("no AgentServiceImpl in ExecHarness")
 * by constructing a real AgentServiceImpl and driving response receipt
 * end-to-end into a real ResponseStore.
 *
 * Pins three contracts called out in #117 (response-streaming coverage):
 *
 *   1. record_command_dispatch() registers the command_id → (plugin, execution_id)
 *      mapping consumed at response receipt; passing an empty
 *      execution_id keeps the recorded one (it never clears it).
 *
 *   2. process_gateway_response() stamps execution_id onto every
 *      StoredResponse (RUNNING and terminal branches both), so the
 *      executions detail drawer's `query_by_execution` path sees the
 *      stream. A response with no recorded mapping degrades cleanly —
 *      execution_id stays empty rather than crashing or fabricating.
 *
 *   3. The HF-1 multi-agent fan-out invariant: the terminal branch
 *      MUST NOT erase the mapping after the first agent's terminal
 *      response, otherwise agents 2..N stamp empty execution_id and
 *      the drawer drops them. This was a real PR-2 hardening regression
 *      (see agent_service_impl.cpp:672-674); the response-store-level
 *      pin at test_workflow_routes.cpp:814 only proves the store
 *      handles two stamped rows — this test proves the upstream path
 *      actually emits two stamped rows from a single mapping.
 */

#include "delivery_pool_metrics.hpp"
#include "agent_service_impl.hpp"
#include "agent_reregistration_apply.hpp"

#include <catch2/catch_test_macros.hpp>

#include "agent_decommission.hpp"
#include "agent_registry.hpp"
#include "app_usage_store.hpp"
#include "audit_store.hpp"
#include "certificate_inventory_store.hpp"
#include "enrollment_token_rejection.hpp"
#include "event_bus.hpp"
#include "execution_scope_rules.hpp" // #9163: the record owner stamp and ExecutionOwnerKey::owns
#include "execution_tracker.hpp"
#include "gateway_mgmt_stub_pool.hpp" // #4672: build_gateway_forward_terminal_failure
#include "gateway_service_impl.hpp"
#include "inventory_store.hpp"
#include "notification_store.hpp"
#include "offload_target_store.hpp"
#include "peer_ip.hpp"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "response_store.hpp"
#include "test_auth_db_pg_helper.hpp" // WS-6 6.2: enrollment state is PG-backed
#include "test_forensics_tier_fixture.hpp" // #4990: the catalogue-derived Forensics plugin set
#include "test_mgmt_group_pg_helper.hpp" // #6352: real PG ManagementGroupStore for Register
#include "test_offload_target_store_pg_helper.hpp"
#include "test_provenance_fake.hpp" // #4990: harness record source when no tracker is wired
#include "test_tracker_scope.hpp"
#include "test_webhook_store_pg_helper.hpp"
#include "typed_inventory_sources.hpp"
#include "analytics_event_store.hpp"
#include "update_registry.hpp"
#include "webhook_store.hpp"
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/auto_approve.hpp>

#include "../test_helpers.hpp"
#include "../test_log_capture.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <random>
#include <regex>
#include <stdexcept>
#include <string>
#include <atomic>
#include <thread>
#include <utility>
#include <vector>

using yuzu::server::AuditStore;
using yuzu::server::kRegisterInvalidAgentIdReasons;
using yuzu::server::NotificationStore;
using yuzu::server::OffloadAuthType;
using yuzu::server::OffloadTargetStore;
using yuzu::server::ResponseStore;
using yuzu::server::StoredResponse;

// #4990: reads in this file are test oracles, not an operator surface, so they take no tier
// restriction (the tier itself is pinned in test_response_store.cpp / test_response_tier_filter.cpp).
namespace {
const auto kAllRows = yuzu::server::ResponseTierFilter::unrestricted_internal_consumer();
} // namespace
using yuzu::server::WebhookStore;
using yuzu::server::detail::AgentRegistry;
using yuzu::server::detail::AgentServiceImpl;
using yuzu::server::detail::EventBus;
using yuzu::test::TrackerScope;
using yuzu::server::auth::PendingTransitionOutcome;
using yuzu::server::pg::PgPool;
namespace pg = yuzu::server::pg;

namespace {

// ResponseStore is now a migrated Postgres store (ADR-0039) — shares the
// "responsestore" template key with test_response_store.cpp (identical setup).
yuzu::test::PgTestTemplate responsestore_tpl{"responsestore", [](const std::string& dsn) {
    PgPool pool{{.conninfo = dsn, .size = 1}};
    ResponseStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("responsestore template: store failed to migrate");
}};

namespace apb = ::yuzu::agent::v1;

// AuditStore migrated to Postgres (ADR-0006) — GatewayResponseHarness below
// clones this pre-migrated template instead of opening a SQLite path.
yuzu::test::PgTestTemplate agent_svc_audit_tpl{"agentaudit", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::AuditStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("agentaudit template: store failed to migrate");
}};

/// Mint an enrollment token (WS-6 6.2: AuthManager now returns a typed
/// `expected` — a store failure here is a test-setup failure). Returns the raw
/// token, shown-once, exactly as the pre-6.2 `create_enrollment_token` did.
std::string mint_enrollment_token(yuzu::server::auth::AuthManager& mgr, const std::string& label,
                                  int max_uses, std::chrono::seconds ttl) {
    auto created = mgr.create_enrollment_token(label, max_uses, ttl, "test-admin");
    REQUIRE(created.has_value());
    return created->raw_token;
}

/// Minimal harness: real AgentServiceImpl wired against in-memory
/// ResponseStore. analytics/notification/webhook stores stay null so
/// the side-effect branches in process_gateway_response short-circuit
/// on their `if (store_)` guards — keeps the test focused on the
/// execution_id stamping invariant.
///
/// MEMBER ORDER LOAD-BEARING: members below are declared in topological
/// order so that every reference captured by `svc` (and by `registry`)
/// points at an already-constructed member, AND so that `responses`
/// destructs AFTER `svc` (it is declared earlier than `svc`, so it
/// destructs later than `svc`). `svc` holds `response_store_` as a raw
/// `ResponseStore*` (set in the body); reordering would create a
/// dangling-pointer hazard at `~svc`. Do not alphabetise.
struct GatewayResponseHarness {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    // WS-6 6.2: enrollment/pending state lives only in AuthDB (Postgres), so the
    // harness owns a PG-backed AuthDB (shared clone, reset per fixture) and wires
    // it into `auth_mgr`. Declared BEFORE auth_mgr so it destructs AFTER it.
    yuzu::test::AuthDbPgShared auth_db;
    yuzu::server::auth::AuthManager auth_mgr;
    yuzu::server::auth::AutoApproveEngine auto_approve;
    ResponseStore responses;
    // AuditStore ported to Postgres (ADR-0006): a template-cloned ephemeral
    // database + pool. This harness's ResponseStore is now also PG-backed
    // (ADR-0039), so both share the caller-supplied pool below.
    std::optional<yuzu::test::PostgresTestDb> audit_db;
    std::optional<yuzu::server::pg::PgPool> audit_pool;
    std::unique_ptr<AuditStore> audit;
    AgentServiceImpl svc{registry,
                         bus,
                         /*require_client_identity=*/false,
                         auth_mgr,
                         auto_approve,
                         metrics,
                         /*gateway_mode=*/false};

    explicit GatewayResponseHarness(pg::PgPool& pool) : responses(pool) {
        REQUIRE(responses.is_open());
        auth_mgr.set_auth_db(auth_db.get());

        if (yuzu::test::pg_admin_dsn_env() == nullptr) {
            SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");
        }
        audit_db.emplace(agent_svc_audit_tpl);
        INFO("[GatewayResponseHarness] audit db status (blank == ok): " << audit_db->error());
        REQUIRE(audit_db->available());
        audit_pool.emplace(yuzu::server::pg::PgPool::Options{.conninfo = audit_db->dsn(), .size = 4});
        audit = std::make_unique<AuditStore>(*audit_pool);
        REQUIRE(audit->is_open());
        svc.set_response_store(&responses);
        svc.set_audit_store(audit.get());
        // #4990: unwired fails closed (error_detail is sanitized for every plugin), so the
        // ordinary-plugin cases below need the set wired like production.
        svc.set_forensics_plugin_set(&yuzu::server::test::forensics_plugin_set());
        // #4990: a frame's plugin comes from a dispatch record; without a tracker this harness
        // answers with the id's prefix (a TrackerScope clears it and reads real records).
        yuzu::test::use_prefix_provenance(svc);
    }

    static apb::CommandResponse make_response(const std::string& command_id,
                                              apb::CommandResponse::Status status,
                                              const std::string& output = "", int exit_code = 0) {
        apb::CommandResponse r;
        r.set_command_id(command_id);
        r.set_status(status);
        r.set_output(output);
        r.set_exit_code(exit_code);
        return r;
    }
};

} // namespace

// ── #872 — notify_exec_tracker wiring through to ExecutionTracker ──────────
//
// Bare GatewayResponseHarness leaves execution_tracker_ at nullptr, so the
// entire notify_exec_tracker body (5-status enum mapping, empty-execution_id
// early-return, null-tracker early-return) was dead in test. TrackerScope
// (test_tracker_scope.hpp) constructs a real ExecutionTracker and wires it via
// set_execution_tracker; destruction order is managed so the borrowed pointer
// in svc is nulled before the tracker destructs (mirrors the production
// shutdown contract documented on AgentServiceImpl::set_execution_tracker).

// ── record_command_dispatch ────────────────────────────────────────────────

TEST_CASE("record_command_dispatch: terminal response stamps mapped execution_id",
          "[pg][agent_service][executions][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    // HA WS-1(1b): record_command_dispatch routes through ExecutionTracker
    // (PG-backed), so this test needs one wired — mirrors the #872 tests.
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-A", "echo", "", "exec-42");

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::SUCCESS,
                                                      /*output=*/"", /*exit_code=*/0);
    h.svc.process_gateway_response("agent-1", resp);

    auto rows_opt = h.responses.query_by_execution("exec-42", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].execution_id == "exec-42");
    CHECK(rows[0].agent_id == "agent-1");
    CHECK(rows[0].instruction_id == "cmd-A");
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::SUCCESS));
}

TEST_CASE("record_command_dispatch: an empty execution_id never erases a recorded one",
          "[pg][agent_service][executions][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-A", "echo", "", "exec-42");
    // A re-drive of the same occurrence that does not carry the execution id (#4990): the record
    // keeps the correlation, and the plugin stays the first writer's.
    h.svc.record_command_dispatch("cmd-A", "echo", "", "");

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", resp);

    auto by_exec = h.responses.query_by_execution("exec-42", kAllRows);
    REQUIRE(by_exec.has_value());
    REQUIRE(by_exec->size() == 1);
    CHECK((*by_exec)[0].execution_id == "exec-42");
    CHECK((*by_exec)[0].plugin == "echo");
}

// #9163: the wrapper threads the dispatch owner to the record, the owner stamped the way
// `ServerImpl::derive_dispatch_caller` stamps it (`stamp_record_owner`, #9703)
// binds a poll only for the session that dispatched, and a different owner on the same id changes
// nothing.
TEST_CASE("record_command_dispatch: the owner is recorded, binds only its own session, and a "
          "conflicting owner leaves the record unchanged (#9163)",
          "[pg][agent_service][executions][owner_key]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    yuzu::server::auth::Session mina;
    mina.username = "mina";
    yuzu::server::auth::Session carol;
    carol.username = "carol";
    yuzu::server::auth::Session svc_token; // a service-scoped token minted by mina
    svc_token.username = "mina";
    svc_token.token_scope_service = "A";
    const auto stamp = [](const yuzu::server::auth::Session& s) {
        yuzu::server::DispatchCaller c;
        yuzu::server::stamp_record_owner(c, s);
        return c.record_owner;
    };

    SECTION("an operator dispatch records the owner and only that operator owns the record") {
        h.svc.record_command_dispatch("echo-own-1", "echo", "sql", "exec-1", nullptr, stamp(mina));
        const auto rec = ts.tracker->lookup_command_record("echo-own-1");
        REQUIRE(rec.has_value());
        CHECK(rec->plugin == "echo");
        CHECK(rec->action == "sql");
        CHECK(rec->execution_id == "exec-1");
        CHECK(yuzu::server::execution_owner_key(mina).owns(*rec));
        CHECK_FALSE(yuzu::server::execution_owner_key(carol).owns(*rec));
        // The minting account's service-scoped token owns nothing, even for its minter's record.
        CHECK_FALSE(yuzu::server::execution_owner_key(svc_token).owns(*rec));
    }
    SECTION("a service-scoped session stamps an empty owner: the record is owned by nobody") {
        CHECK(stamp(svc_token).empty());
        h.svc.record_command_dispatch("echo-own-2", "echo", "sql", "exec-1", nullptr,
                                      stamp(svc_token));
        const auto rec = ts.tracker->lookup_command_record("echo-own-2");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key.empty());
        CHECK_FALSE(yuzu::server::execution_owner_key(mina).owns(*rec));
        CHECK_FALSE(yuzu::server::execution_owner_key(svc_token).owns(*rec));
    }
    SECTION("a dispatch with no owner argument records an empty owner") {
        h.svc.record_command_dispatch("echo-own-3", "echo", "sql", "exec-1");
        const auto rec = ts.tracker->lookup_command_record("echo-own-3");
        REQUIRE(rec.has_value());
        CHECK(rec->owner_key.empty());
        CHECK_FALSE(yuzu::server::execution_owner_key(mina).owns(*rec));
    }
    SECTION("a second dispatch of the same id by another operator changes nothing") {
        h.svc.record_command_dispatch("echo-own-4", "echo", "sql", "exec-1", nullptr, stamp(mina));
        h.svc.record_command_dispatch("echo-own-4", "echo", "sql", "exec-2", nullptr, stamp(carol));
        const auto rec = ts.tracker->lookup_command_record("echo-own-4");
        REQUIRE(rec.has_value());
        CHECK(rec->execution_id == "exec-1");
        CHECK(yuzu::server::execution_owner_key(mina).owns(*rec));
        CHECK_FALSE(yuzu::server::execution_owner_key(carol).owns(*rec));
    }
}

// ── process_gateway_response: per-status branches ──────────────────────────

TEST_CASE("process_gateway_response: RUNNING streaming row carries execution_id",
          "[pg][agent_service][executions][pr2]") {
    // The RUNNING branch lives at agent_service_impl.cpp:597-655 — it both
    // stores a streaming row and stamps execution_id from the same
    // ExecutionTracker-backed correlation lookup (HA WS-1(1b)). Pin both
    // halves: the row exists AND it carries the tag.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-stream", "echo", "", "exec-stream");

    auto running =
        GatewayResponseHarness::make_response("cmd-stream", apb::CommandResponse::RUNNING,
                                              /*output=*/"row-1");
    h.svc.process_gateway_response("agent-1", running);

    auto rows_opt = h.responses.query_by_execution("exec-stream", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::RUNNING));
    CHECK(rows[0].output == "row-1");
}

TEST_CASE("process_gateway_response: FAILURE preserves error_detail and execution_id",
          "[pg][agent_service][executions][pr2]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-fail", "echo", "", "exec-fail");

    auto resp = GatewayResponseHarness::make_response("cmd-fail", apb::CommandResponse::FAILURE,
                                                      /*output=*/"",
                                                      /*exit_code=*/2);
    resp.mutable_error()->set_message("plugin returned non-zero");
    h.svc.process_gateway_response("agent-1", resp);

    auto rows_opt = h.responses.query_by_execution("exec-fail", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].error_detail == "plugin returned non-zero");
    CHECK(rows[0].execution_id == "exec-fail");
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::FAILURE));
}

// ── Response ingest admission (response_ingest_gate.hpp) ───────────────────
//
// A gateway frame's store and tracker writes run only once an ingest permit is free: with the
// one permit held elsewhere, process_gateway_response WAITS (nothing stored, one waiter) and
// stores the frame once the permit is released, never drops it. The direct Subscribe twin has no
// unit harness; tests/test_response_ingest_gate_wiring_lexical.py pins it.
TEST_CASE("process_gateway_response: waits for an ingest permit and then stores the frame",
          "[pg][agent_service][ingest_gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-gate", "echo", "", "exec-gate");
    h.svc.set_response_ingest_capacity(1);

    auto held = h.svc.response_ingest_gate().enter(yuzu::server::IngestPath::kGateway);
    std::atomic<bool> returned{false};
    std::thread frame_thread([&] {
        auto resp = GatewayResponseHarness::make_response("cmd-gate", apb::CommandResponse::SUCCESS);
        h.svc.process_gateway_response("agent-1", resp);
        returned = true;
    });
    for (int i = 0; i < 200 && h.svc.response_ingest_gate().waiting() == 0; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    CHECK(h.svc.response_ingest_gate().waiting() == 1);
    CHECK_FALSE(returned.load());
    {
        auto rows = h.responses.query_by_execution("exec-gate", kAllRows);
        REQUIRE(rows.has_value());
        CHECK(rows->empty()); // not stored while waiting
    }
    { auto release = std::move(held); }
    frame_thread.join();
    CHECK(returned.load());
    auto rows = h.responses.query_by_execution("exec-gate", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].status == static_cast<int>(apb::CommandResponse::SUCCESS));
    CHECK(h.svc.response_ingest_gate().in_use() == 0);
}

// A gateway frame that gets no permit within the wait budget is dropped on the counted path:
// nothing stored, ingest_dropped_total{reason=ingest_gate_timeout} incremented, and the pair is
// recorded as not fully stored (the in-memory unverified-frame record), with no database work.
TEST_CASE("process_gateway_response: a frame past the ingest wait budget is dropped and counted",
          "[pg][agent_service][ingest_gate]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-late", "echo", "", "exec-late");
    h.svc.set_response_ingest_capacity(1);
    h.svc.set_response_ingest_wait_budget(std::chrono::milliseconds{100});

    auto held = h.svc.response_ingest_gate().enter(yuzu::server::IngestPath::kDirect);
    std::thread frame_thread([&] {
        auto resp = GatewayResponseHarness::make_response("cmd-late", apb::CommandResponse::SUCCESS);
        h.svc.process_gateway_response("agent-1", resp);
    });
    frame_thread.join(); // returns after the budget, without the permit
    { auto release = std::move(held); }
    CHECK(h.metrics
              .counter("yuzu_server_response_ingest_dropped_total",
                       {{"reason", "ingest_gate_timeout"}})
              .value() == 1);
    CHECK(h.svc.response_recorded_unverified("cmd-late", "agent-1"));
    auto rows = h.responses.query_by_execution("exec-late", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
}

// Gate 3 F5: a batch end's synthetic outcomes give their protective permit back every
// kSyntheticOutcomesPerPermit outcomes, so another protective answer waiting behind them is
// admitted part-way through (FIFO), not after the whole set; and none of the set is dropped.
TEST_CASE("process_gateway_synthetic_outcomes: gives its permit back part-way, drops nothing",
          "[pg][agent_service][ingest_gate][f5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-chunk", "firewall", "", "exec-chunk");
    constexpr std::size_t kN = 100;
    std::vector<yuzu::server::GatewaySyntheticOutcome> outcomes;
    for (std::size_t i = 0; i < kN; ++i)
        outcomes.push_back({"agent-" + std::to_string(i),
                            yuzu::server::build_gateway_forward_terminal_failure(
                                "cmd-chunk", "gateway_no_response", "no answer")});
    h.svc.set_response_ingest_capacity(1); // 0 = unbounded: the gate would admit everyone
    auto& gate = h.svc.response_ingest_gate();
    const auto poll = [](auto&& pred) {
        for (int i = 0; i < 2000 && !pred(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
        return pred();
    };

    // Both protective permits are held by two holder threads (a thread re-entering the gate
    // reuses its own permit, so each holder needs its own thread).
    std::array<std::atomic<bool>, 2> release_holder{};
    std::atomic<int> holders_in{0};
    std::atomic<bool> abandon{false};
    std::atomic<bool> release_other{false};
    std::vector<std::thread> holders;
    std::thread batch;
    std::thread other;
    // A failed REQUIRE unwinds through here: every thread is released and joined (bounded).
    struct Joiner {
        std::function<void()> fn;
        ~Joiner() { fn(); }
    } const joiner{[&] {
        for (auto& r : release_holder)
            r = true;
        release_other = true;
        abandon = true;
        for (auto* t : {&batch, &other})
            if (t->joinable())
                t->join();
        for (auto& t : holders)
            if (t.joinable())
                t.join();
    }};
    for (int k = 0; k < 2; ++k)
        holders.emplace_back([&, k] {
            auto p = gate.enter(yuzu::server::IngestPath::kProtective);
            if (p.admitted())
                ++holders_in;
            for (int i = 0; i < 6000 && !release_holder[k]; ++i) // bounded: 30 s
                std::this_thread::sleep_for(std::chrono::milliseconds{5});
        });
    REQUIRE(poll([&] { return holders_in.load() == 2; }));

    std::atomic<bool> batch_done{false};
    batch = std::thread([&] {
        h.svc.process_gateway_synthetic_outcomes(outcomes, /*protective=*/true, abandon);
        batch_done = true;
    });
    REQUIRE(poll([&] { return gate.waiting() == 1; }));
    // Another protective answer queues behind the batch end.
    std::atomic<bool> other_admitted{false};
    std::atomic<std::size_t> rows_when_admitted{0};
    other = std::thread([&] {
        auto p = gate.enter_until_admitted(yuzu::server::IngestPath::kProtective, abandon);
        if (p.admitted()) {
            auto rows = h.responses.query_by_execution("exec-chunk", kAllRows);
            rows_when_admitted = rows ? rows->size() : 0;
            other_admitted = true;
        }
        for (int i = 0; i < 6000 && !release_other; ++i) // bounded: 30 s
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
    });
    REQUIRE(poll([&] { return gate.waiting() == 2; }));
    // ONE permit free: the batch takes it (FIFO first); `other` waits until the batch gives it
    // back after its first chunk, then is admitted ahead of the batch's re-entry. Without the
    // give-back `other` would be admitted only after all kN outcomes.
    release_holder[0] = true;
    holders[0].join();
    REQUIRE(poll([&] { return other_admitted.load(); }));
    CHECK(rows_when_admitted.load() ==
          AgentServiceImpl::kSyntheticOutcomesPerPermit);
    CHECK_FALSE(batch_done.load());
    release_other = true;
    other.join();
    release_holder[1] = true;
    holders[1].join();
    REQUIRE(poll([&] { return batch_done.load(); }));
    batch.join();
    auto rows = h.responses.query_by_execution("exec-chunk", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->size() == kN); // nothing dropped
    CHECK(gate.in_use(yuzu::server::IngestPath::kProtective) == 0);
}

TEST_CASE("process_gateway_synthetic_outcomes: at shutdown past the shared apply budget, the "
          "rest are counted and not written (Gate 4 UP-4)",
          "[pg][agent_service][ingest_gate][g4]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-stop", "firewall", "", "exec-stop");
    std::vector<yuzu::server::GatewaySyntheticOutcome> outcomes;
    for (int i = 0; i < 50; ++i)
        outcomes.push_back({"agent-" + std::to_string(i),
                            yuzu::server::build_gateway_forward_terminal_failure(
                                "cmd-stop", "gateway_forward_shutdown", "stopped")});
    std::atomic<bool> abandon{false};
    // Not stopping: the budget does not apply, everything is written.
    h.svc.process_gateway_synthetic_outcomes({outcomes.begin(), outcomes.begin() + 10}, true,
                                             abandon);
    // Stopping, budget spent: the rest are dropped at once, none written, each counted.
    abandon = true;
    h.svc.spend_stop_budget_for_test();
    const auto t0 = std::chrono::steady_clock::now();
    h.svc.process_gateway_synthetic_outcomes({outcomes.begin() + 10, outcomes.end()}, true,
                                             abandon);
    CHECK(std::chrono::steady_clock::now() - t0 < std::chrono::seconds{2});
    auto rows = h.responses.query_by_execution("exec-stop", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->size() == 10);
    CHECK(h.svc.response_recorded_unverified("cmd-stop", "agent-10"));
    CHECK(h.svc.response_recorded_unverified("cmd-stop", "agent-49"));
    CHECK_FALSE(h.svc.response_recorded_unverified("cmd-stop", "agent-0"));
}

TEST_CASE("process_gateway_synthetic_outcomes: the bounded mode waits one budget for one "
          "permit, then counts every outcome as dropped (Gate 5 M2)",
          "[pg][agent_service][ingest_gate][g5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-bounded", "echo", "", "exec-bounded");
    std::vector<yuzu::server::GatewaySyntheticOutcome> outcomes;
    for (int i = 0; i < 100; ++i)
        outcomes.push_back({"agent-" + std::to_string(i),
                            yuzu::server::build_gateway_forward_terminal_failure(
                                "cmd-bounded", "gateway_unknown_cluster", "no cluster")});
    h.svc.set_response_ingest_capacity(1);
    h.svc.set_response_ingest_wait_budget(std::chrono::milliseconds{300});
    auto& gate = h.svc.response_ingest_gate();
    std::atomic<bool> abandon{false};
    // Admitted: ONE permit for the whole set (one admission, not one per 32), all written.
    h.svc.process_gateway_synthetic_outcomes(
        {outcomes.begin(), outcomes.begin() + 50}, false, abandon,
        AgentServiceImpl::SyntheticApply::kBounded);
    // The only shared permit is held: the bounded call gives up after one budget, all counted.
    std::atomic<bool> release{false};
    std::atomic<bool> holding{false};
    std::thread holder([&] {
        auto p = gate.enter(yuzu::server::IngestPath::kDirect);
        holding = p.admitted();
        for (int i = 0; i < 6000 && !release; ++i) // bounded: 30 s
            std::this_thread::sleep_for(std::chrono::milliseconds{5});
    });
    for (int i = 0; i < 2000 && !holding; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds{5});
    REQUIRE(holding.load());
    const auto t0 = std::chrono::steady_clock::now();
    h.svc.process_gateway_synthetic_outcomes(
        {outcomes.begin() + 50, outcomes.end()}, false, abandon,
        AgentServiceImpl::SyntheticApply::kBounded);
    const auto took = std::chrono::steady_clock::now() - t0;
    release = true;
    holder.join();
    CHECK(took >= std::chrono::milliseconds{250});
    CHECK(took < std::chrono::seconds{3});
    auto rows = h.responses.query_by_execution("exec-bounded", kAllRows);
    REQUIRE(rows.has_value());
    CHECK(rows->size() == 50);
    CHECK(h.svc.response_recorded_unverified("cmd-bounded", "agent-50"));
    CHECK(h.svc.response_recorded_unverified("cmd-bounded", "agent-99"));
    CHECK_FALSE(h.svc.response_recorded_unverified("cmd-bounded", "agent-0"));
}

TEST_CASE("process_gateway_synthetic_outcomes: in the bounded mode a slot lost in a retry yield "
          "is not re-entered with a fresh budget; the rest are counted (re-review G8-S1)",
          "[pg][agent_service][ingest_gate][g5]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    std::vector<yuzu::server::GatewaySyntheticOutcome> outcomes;
    for (int i = 0; i < 10; ++i)
        outcomes.push_back({"agent-" + std::to_string(i),
                            yuzu::server::build_gateway_forward_terminal_failure(
                                "cmd-lost", "gateway_unknown_cluster", "no cluster")});
    h.svc.set_response_ingest_capacity(1);
    h.svc.set_response_ingest_wait_budget(std::chrono::milliseconds{400});
    auto& gate = h.svc.response_ingest_gate();
    std::atomic<bool> abandon{false};
    std::atomic<int> applied{0};
    std::atomic<bool> lost{false};
    std::thread other;
    // The first outcome's "store" yields for a retry while another frame waits; that frame takes
    // the slot and keeps it past this call's deadline (600 ms after it is admitted), so the yield
    // loses the slot. Before the fix the loop then re-entered with a fresh 400 ms budget, was
    // admitted when the other frame let go, and applied the next outcome.
    h.svc.set_synthetic_apply_for_test([&](const yuzu::server::GatewaySyntheticOutcome&) {
        if (applied++ > 0)
            return;
        other = std::thread([&] {
            auto p = gate.enter(yuzu::server::IngestPath::kDirect);
            if (p.admitted())
                std::this_thread::sleep_for(std::chrono::milliseconds{600});
        });
        for (int i = 0; i < 2000 && gate.waiting() == 0; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        lost = !gate.yield_for_retry();
    });
    const auto t0 = std::chrono::steady_clock::now();
    h.svc.process_gateway_synthetic_outcomes(outcomes, false, abandon,
                                             AgentServiceImpl::SyntheticApply::kBounded);
    const auto took = std::chrono::steady_clock::now() - t0;
    if (other.joinable())
        other.join();
    h.svc.set_synthetic_apply_for_test({});
    REQUIRE(lost.load());
    CHECK(applied.load() == 1); // never re-admitted for the second outcome
    CHECK(took < std::chrono::milliseconds{700}); // one budget, not two
    for (int i = 1; i < 10; ++i)
        CHECK(h.svc.response_recorded_unverified("cmd-lost", "agent-" + std::to_string(i)));
}

// ── #4672 — gateway-forward terminal-failure synthesis resolves the
//    command_id exactly like a real gateway response would ────────────────
//
// forward_gateway_pending's four terminal-failure branches (unauthenticated,
// exhausted unavailable, unknown_cluster, a stream with no legitimate
// resolution for the targeted agent) build a synthetic FAILURE CommandResponse
// (build_gateway_forward_terminal_failure, gateway_mgmt_stub_pool.hpp) and
// apply it through THIS SAME process_gateway_response path — never a bespoke
// second mechanism. These tests drive that exact call shape end-to-end so a
// regression that stops calling process_gateway_response on one of those
// branches (or that starts double-resolving) is caught here rather than only
// by reading forward_gateway_pending's un-unit-testable body.

TEST_CASE("process_gateway_response: a #4672 synthetic gateway-forward terminal failure "
          "resolves the command's execution row exactly like a real FAILURE response",
          "[pg][agent_service][executions][4672]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-gwfwd", "echo", "", "exec-gwfwd");

    auto synth = yuzu::server::build_gateway_forward_terminal_failure(
        "cmd-gwfwd", "gateway_unauthenticated",
        "Gateway REJECTED by the gateway's mgmt-plane peer pin (UNAUTHENTICATED) — command "
        "not delivered");
    h.svc.process_gateway_response("agent-1", synth);

    auto rows_opt = h.responses.query_by_execution("exec-gwfwd", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::FAILURE));
    // pr-rev finding (FortitudeEtc/Codex+Kimi, SHOULD, 2026-09-22): the
    // reason code is now prefixed onto the persisted message (see
    // build_gateway_forward_terminal_failure's updated doc comment).
    CHECK(rows[0].error_detail ==
         "[gateway_unauthenticated] Gateway REJECTED by the gateway's mgmt-plane peer pin "
         "(UNAUTHENTICATED) — command not delivered");
    CHECK(rows[0].execution_id == "exec-gwfwd");
    CHECK(rows[0].agent_id == "agent-1");
    CHECK(rows[0].instruction_id == "cmd-gwfwd");
}

TEST_CASE("process_gateway_response: a command left RUNNING then hit by a #4672 synthetic "
          "terminal failure ends up FAILURE, never stuck RUNNING (the bug #4672 closes)",
          "[pg][agent_service][executions][4672]") {
    // Before #4672, forward_gateway_pending's terminal-failure branches
    // logged + counted + dropped: a command that streamed a RUNNING frame
    // and then hit e.g. exhausted UNAVAILABLE retries never got a matching
    // terminal write, so its execution/response row idled at RUNNING
    // forever (only the executions-ladder materialise timeout, a much later
    // and coarser signal, would eventually notice). This pins the fix: the
    // SAME command_id, first a real RUNNING frame, then the synthesized
    // terminal failure — the row must resolve to FAILURE, not stay RUNNING
    // and not produce a second, orphaned row.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-stuck", "echo", "", "exec-stuck");

    auto running = GatewayResponseHarness::make_response(
        "cmd-stuck", apb::CommandResponse::RUNNING, /*output=*/"still going");
    h.svc.process_gateway_response("agent-1", running);

    auto synth = yuzu::server::build_gateway_forward_terminal_failure(
        "cmd-stuck", "gateway_unavailable",
        "Gateway unreachable after 3 attempts — command not delivered");
    h.svc.process_gateway_response("agent-1", synth);

    auto rows_opt = h.responses.query_by_execution("exec-stuck", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1); // updated in place, not a second orphaned row
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::FAILURE));
    CHECK(rows[0].error_detail ==
         "[gateway_unavailable] Gateway unreachable after 3 attempts — command not delivered");
}

TEST_CASE("process_gateway_response: each of the six forward reason codes produces a distinct, "
          "resolved FAILURE row",
          "[pg][agent_service][executions][4672]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    struct Case {
        const char* command_id;
        const char* reason;
    };
    // Gate 4 consistency-auditor SHOULD (2026-09-21): this list previously
    // omitted "gateway_forward_failed" (the generic non-UNAVAILABLE
    // grpc-status branch, the 5th of forward_gateway_pending's 5 terminal-
    // failure call sites) — a typo/rename there would have gone uncaught. The sixth code,
    // "gateway_forward_spawn_failed" (#2146), is passed by the spawn/setup guard around the whole
    // per-command body; six reason codes, seven call sites ("gateway_unavailable" is passed at two).
    const Case cases[] = {
        {"cmd-unauth", "gateway_unauthenticated"},
        {"cmd-unavail", "gateway_unavailable"},
        {"cmd-unknown-cluster", "gateway_unknown_cluster"},
        {"cmd-mismatch", "gateway_agent_mismatch"},
        {"cmd-forward-failed", "gateway_forward_failed"},
        {"cmd-forward-spawn-failed", "gateway_forward_spawn_failed"},
    };
    for (const auto& c : cases) {
        INFO("reason=" << c.reason);
        auto synth =
            yuzu::server::build_gateway_forward_terminal_failure(c.command_id, c.reason, c.reason);
        h.svc.process_gateway_response("agent-1", synth);

        auto by_cmd_opt = h.responses.get_by_instruction(c.command_id, kAllRows);
        REQUIRE(by_cmd_opt.has_value());
        const auto& by_cmd = *by_cmd_opt;
        REQUIRE(by_cmd.size() == 1);
        CHECK(by_cmd[0].status == static_cast<int>(apb::CommandResponse::FAILURE));
        CHECK(by_cmd[0].error_detail == std::string("[") + c.reason + "] " + c.reason);
    }
}

TEST_CASE("process_gateway_response: unmapped command_id stamps empty execution_id",
          "[pg][agent_service][executions][pr2]") {
    // Out-of-band dispatch (CLI / direct gRPC) bypasses the dispatch path
    // that calls record_command_dispatch. The receipt path must degrade to an
    // empty execution_id rather than crashing or inventing a value.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    // Tracker wired (open, no mapping recorded) so this exercises the real
    // "no row for this command_id" degrade, not a coincidental null-tracker
    // early-return that would pass for the wrong reason.
    TrackerScope ts{h.svc, pool};
    auto resp = GatewayResponseHarness::make_response("cmd-orphan", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", resp);

    auto by_cmd_opt = h.responses.get_by_instruction("cmd-orphan", kAllRows);
    REQUIRE(by_cmd_opt.has_value());
    const auto& by_cmd = *by_cmd_opt;
    REQUIRE(by_cmd.size() == 1);
    CHECK(by_cmd[0].execution_id.empty());
}

// ── HF-1 multi-agent fan-out invariant ─────────────────────────────────────

TEST_CASE("process_gateway_response: terminal branch does NOT erase mapping "
          "(HF-1 multi-agent fan-out invariant)",
          "[pg][agent_service][executions][pr2][hardening]") {
    // PR-2 ladder regression. Pre-fix, the terminal branch erased the
    // command_id -> execution_id mapping (then an in-process
    // cmd_execution_ids_ map, now HA WS-1(1b)'s PG-backed
    // command_execution table) on the FIRST agent's response, so agents
    // 2..N stamped empty execution_id and the executions drawer dropped
    // them. The fix keeps the mapping live until it ages out via
    // ExecutionTracker::reap_command_execution_mappings. This test drives
    // the path the test_workflow_routes pin couldn't reach (it operated on
    // ResponseStore directly).
    //
    // Fan out across 4 agents and mix terminal statuses (SUCCESS / FAILURE /
    // TIMEOUT) to pin two distinct invariants simultaneously: (a) the
    // mapping survives every terminal-status code path (`else` branch at
    // agent_service_impl.cpp:656 covers all non-RUNNING statuses uniformly,
    // a future split that re-introduces an erase on FAILURE-only or
    // TIMEOUT-only would slip past a SUCCESS-only test); and (b) tail
    // agents (#4) past the smallest fan-out width still stamp correctly,
    // closing the off-by-one window where a regression could erase after
    // exactly N=3 calls.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-fan", "echo", "", "exec-fan");

    struct AgentTerminal {
        const char* agent;
        apb::CommandResponse::Status status;
    };
    const AgentTerminal terminals[] = {
        {"agent-1", apb::CommandResponse::SUCCESS},
        {"agent-2", apb::CommandResponse::FAILURE},
        {"agent-3", apb::CommandResponse::TIMEOUT},
        {"agent-4", apb::CommandResponse::SUCCESS},
    };
    for (const auto& t : terminals) {
        auto r = GatewayResponseHarness::make_response("cmd-fan", t.status);
        h.svc.process_gateway_response(t.agent, r);
    }

    auto rows_opt = h.responses.query_by_execution("exec-fan", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 4);
    for (const auto& row : rows) {
        CHECK(row.execution_id == "exec-fan");
        CHECK(row.error_detail.empty()); // SUCCESS path must not invent error_detail
    }
}

TEST_CASE("process_gateway_response: __timing__ sentinel takes the early-return "
          "branch and does NOT store",
          "[pg][agent_service][executions][pr2]") {
    // The RUNNING branch at agent_service_impl.cpp:599-606 short-circuits
    // for output starting with "__timing__|" — these are out-of-band
    // dashboard-stat payloads, not command output. They must NOT appear
    // in ResponseStore (no execution_id stamp, no instruction row).
    // Without this pin, a refactor that hoists the store block above the
    // sentinel guard would silently start persisting timing rows under the
    // execution_id, which the drawer would then surface as bogus output.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-time", "echo", "", "exec-time");

    auto timing = GatewayResponseHarness::make_response("cmd-time", apb::CommandResponse::RUNNING,
                                                        /*output=*/"__timing__|elapsed=42");
    h.svc.process_gateway_response("agent-1", timing);

    auto time_by_exec = h.responses.query_by_execution("exec-time", kAllRows);
    REQUIRE(time_by_exec.has_value());
    CHECK(time_by_exec->empty());
    auto time_by_cmd = h.responses.get_by_instruction("cmd-time", kAllRows);
    REQUIRE(time_by_cmd.has_value());
    CHECK(time_by_cmd->empty());
}

TEST_CASE("process_gateway_response: terminal SUCCESS folds into existing RUNNING rows",
          "[pg][agent_service][executions][pr2]") {
    // Post-UAT 2026-05-06: an empty-output terminal frame is folded into
    // the existing RUNNING rows in place via
    // ResponseStore::finalize_terminal_status, instead of inserting a
    // separate sentinel row that operators misread as a failed run that
    // happened "before" the data row. Two streaming RUNNING rows + a
    // terminal SUCCESS = 2 rows, both updated to SUCCESS, both still
    // tagged with the same execution_id.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-mix", "echo", "", "exec-mix");

    auto r1 = GatewayResponseHarness::make_response("cmd-mix", apb::CommandResponse::RUNNING,
                                                    /*output=*/"line-1");
    h.svc.process_gateway_response("agent-1", r1);
    auto r2 = GatewayResponseHarness::make_response("cmd-mix", apb::CommandResponse::RUNNING,
                                                    /*output=*/"line-2");
    h.svc.process_gateway_response("agent-1", r2);
    auto r3 = GatewayResponseHarness::make_response("cmd-mix", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", r3);

    auto rows_opt = h.responses.query_by_execution("exec-mix", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 2);
    for (const auto& row : rows) {
        CHECK(row.status == static_cast<int>(apb::CommandResponse::SUCCESS));
        CHECK(row.execution_id == "exec-mix");
    }
}

TEST_CASE("process_gateway_response: terminal frame WITH output still inserts",
          "[pg][agent_service][executions][pr2]") {
    // Edge case: a plugin whose terminal frame carries the result data
    // (rather than streaming via RUNNING + sentinel terminal) should
    // still produce a row, since finalize_terminal_status only fires
    // when the terminal output is empty.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-direct", "echo", "", "exec-direct");
    auto only = GatewayResponseHarness::make_response("cmd-direct", apb::CommandResponse::SUCCESS,
                                                      /*output=*/"final-data");
    h.svc.process_gateway_response("agent-1", only);

    auto rows_opt = h.responses.query_by_execution("exec-direct", kAllRows);
    REQUIRE(rows_opt.has_value());
    const auto& rows = *rows_opt;
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].status == static_cast<int>(apb::CommandResponse::SUCCESS));
    CHECK(rows[0].output == "final-data");
}

TEST_CASE("process_gateway_response: re-mapping a command_id updates the stamp",
          "[pg][agent_service][executions][pr2]") {
    // Defensive contract: if the dispatch path overwrites a command_id's
    // mapping (e.g. retry under a new execution row), responses arriving
    // after the overwrite stamp the new execution_id. Old execution_id
    // sees only pre-overwrite responses.
    //
    // Post-UAT 2026-05-06: the terminal-frame finalize path is scoped by
    // execution_id, so a terminal SUCCESS arriving after the re-mapping
    // does NOT fold back onto the old execution's row. With no RUNNING
    // row under exec-new, finalize matches zero rows and falls through
    // to insert (preserving the re-mapping invariant).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    h.svc.record_command_dispatch("cmd-re", "echo", "", "exec-old");
    auto first = GatewayResponseHarness::make_response("cmd-re", apb::CommandResponse::RUNNING,
                                                       /*output=*/"old");
    h.svc.process_gateway_response("agent-1", first);

    h.svc.record_command_dispatch("cmd-re", "echo", "", "exec-new");
    auto second = GatewayResponseHarness::make_response("cmd-re", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", second);

    auto old_rows_opt = h.responses.query_by_execution("exec-old", kAllRows);
    REQUIRE(old_rows_opt.has_value());
    const auto& old_rows = *old_rows_opt;
    REQUIRE(old_rows.size() == 1);
    CHECK(old_rows[0].status == static_cast<int>(apb::CommandResponse::RUNNING));

    auto new_rows_opt = h.responses.query_by_execution("exec-new", kAllRows);
    REQUIRE(new_rows_opt.has_value());
    const auto& new_rows = *new_rows_opt;
    REQUIRE(new_rows.size() == 1);
    CHECK(new_rows[0].status == static_cast<int>(apb::CommandResponse::SUCCESS));
}

// ── #826 — Subscribe peer-mismatch IP extraction ───────────────────────────

TEST_CASE("AgentServiceImpl::extract_peer_ip handles ipv4/ipv6/unix peer encodings",
          "[agent_service][peer_mismatch][issue826]") {
    // gRPC peer encoding is documented at
    // src/core/lib/iomgr/parse_address.cc; the parser must round-trip
    // every shape it produces so the Subscribe peer-mismatch check can
    // operate on IPs (ports differ per-RPC, IPs do not).
    using yuzu::server::detail::AgentServiceImpl;

    CHECK(AgentServiceImpl::extract_peer_ip("ipv4:1.2.3.4:5678") == "1.2.3.4");
    CHECK(AgentServiceImpl::extract_peer_ip("ipv4:127.0.0.1:50051") == "127.0.0.1");
    CHECK(AgentServiceImpl::extract_peer_ip("ipv6:[::1]:50051") == "::1");
    CHECK(AgentServiceImpl::extract_peer_ip("ipv6:[2001:db8::1]:443") == "2001:db8::1");
    // unix-domain sockets have no IP to extract → empty. Caller MUST
    // treat empty as a mismatch (never as a wild match) to avoid #826.
    CHECK(AgentServiceImpl::extract_peer_ip("unix:/tmp/sock").empty());
    CHECK(AgentServiceImpl::extract_peer_ip("").empty());
    // Malformed/unknown scheme → empty
    CHECK(AgentServiceImpl::extract_peer_ip("garbage").empty());
    CHECK(AgentServiceImpl::extract_peer_ip("ipv6:no-brackets:8080").empty());
    CHECK(AgentServiceImpl::extract_peer_ip("ipv6:[unclosed").empty());
}

TEST_CASE("extract_peer_ip strict-mode rejects malformed addresses (#1058)",
          "[agent_service][peer_mismatch][issue1058]") {
    using yuzu::server::detail::extract_peer_ip;
    // ipv4 bodies that are not a valid dotted-quad → empty. The previous lax
    // parser returned a half-parsed substring that could slip past the #826
    // binding comparison.
    CHECK(extract_peer_ip("ipv4:not.an.ip:80").empty());
    CHECK(extract_peer_ip("ipv4:1.2.3:80").empty());     // 3 octets
    CHECK(extract_peer_ip("ipv4:1.2.3.4.5:80").empty()); // 5 octets
    CHECK(extract_peer_ip("ipv4:999.1.1.1:80").empty()); // octet > 255
    CHECK(extract_peer_ip("ipv4:1.2.3.4.:80").empty());  // trailing dot
    CHECK(extract_peer_ip("ipv4::80").empty());          // empty address
    CHECK(extract_peer_ip("ipv4:01.02.03.04:80").empty()); // leading-zero octets (non-canonical)
    CHECK(extract_peer_ip("ipv4:1.2.3.04:80").empty());    // single leading-zero octet
    CHECK(extract_peer_ip("ipv4:0.0.0.0:80") == "0.0.0.0"); // bare-zero octets are canonical
    // ipv6 bodies with non-hex junk in the address → empty
    CHECK(extract_peer_ip("ipv6:[xyz]:80").empty());
    CHECK(extract_peer_ip("ipv6:[g::1]:80").empty()); // 'g' not hex
    CHECK(extract_peer_ip("ipv6:[]:80").empty());     // empty address
    CHECK(extract_peer_ip("ipv6:[1234]:80").empty()); // no colon → not v6
    // valid shapes still pass, including a v6 zone id (interface name is
    // non-hex but legitimate after '%').
    CHECK(extract_peer_ip("ipv4:10.0.0.1:443") == "10.0.0.1");
    CHECK(extract_peer_ip("ipv6:[fe80::1%eth0]:443") == "fe80::1%eth0");
}

TEST_CASE("extract_peer_ip canonicalizes IPv6 to lowercase (#1058)",
          "[agent_service][peer_mismatch][issue1058]") {
    using yuzu::server::detail::extract_peer_ip;
    // Register-side vs subscribe-side comparison must not depend on hex
    // casing — both sides route through this function so lowercasing is
    // symmetric. (gRPC emits canonical lowercase today; this defends the
    // comparison if that ever changes.)
    CHECK(extract_peer_ip("ipv6:[2001:DB8::1]:443") == "2001:db8::1");
    CHECK(extract_peer_ip("ipv6:[FE80::AbCd]:443") == "fe80::abcd");
    // IPv4-mapped IPv6 (dual-stack listener accepting an IPv4 client) — '.' is
    // allowed in the v6 body; uppercase folds to lower.
    CHECK(extract_peer_ip("ipv6:[::ffff:1.2.3.4]:80") == "::ffff:1.2.3.4");
    CHECK(extract_peer_ip("ipv6:[::FFFF:1.2.3.4]:80") == "::ffff:1.2.3.4");
    CHECK(extract_peer_ip("ipv4:1.2.3.4:5") == "1.2.3.4"); // ipv4 needs no folding
}

TEST_CASE("extract_peer_ip register/subscribe comparison is casing-symmetric (#1058)",
          "[agent_service][peer_mismatch][issue1058]") {
    using yuzu::server::detail::extract_peer_ip;
    // The #826 binding check compares extract_peer_ip(register) vs
    // extract_peer_ip(subscribe). The same IP in different hex casing / port
    // MUST compare equal after canonicalization, or a legit agent reconnecting
    // via a differently-cased peer string would be locked out.
    CHECK(extract_peer_ip("ipv6:[FE80::1]:443") == extract_peer_ip("ipv6:[fe80::1]:9999"));
    CHECK(extract_peer_ip("ipv6:[2001:DB8::AB]:1") == extract_peer_ip("ipv6:[2001:db8::ab]:2"));
    CHECK(extract_peer_ip("ipv4:1.2.3.4:443") == extract_peer_ip("ipv4:1.2.3.4:55"));
}

TEST_CASE("extract_peer_ip never returns junk on arbitrary input (#1058)",
          "[agent_service][peer_mismatch][issue1058][fuzz]") {
    using yuzu::server::detail::extract_peer_ip;
    using yuzu::server::detail::is_plausible_ipv6;
    using yuzu::server::detail::is_valid_ipv4;
    // Deterministic fuzz: random bytes from a hostile alphabet (colons,
    // brackets, percent, whitespace, non-hex letters) must never throw, and any
    // non-empty result must itself validate as one of the two accepted shapes —
    // the strict-mode guarantee under adversarial input.
    std::mt19937 rng(0xC0FFEE);
    const std::string alphabet = "ipv46:[]%.-_0123456789abcdefABCDEFxyz/ \t";
    std::uniform_int_distribution<std::size_t> len_dist(0, 40);
    std::uniform_int_distribution<std::size_t> ch_dist(0, alphabet.size() - 1);
    for (int iter = 0; iter < 20000; ++iter) {
        std::string s;
        const std::size_t n = len_dist(rng);
        for (std::size_t i = 0; i < n; ++i)
            s.push_back(alphabet[ch_dist(rng)]);
        const auto out = extract_peer_ip(s);
        if (!out.empty()) {
            CHECK((is_valid_ipv4(out) || is_plausible_ipv6(out)));
        }
    }
}

// ── #1064 — normalize_bare_ip (gateway_observed_peer parsing) ───────────────

TEST_CASE("normalize_bare_ip accepts canonical bare IPs, rejects junk (#1064)",
          "[agent_service][peer_mismatch][issue1064]") {
    using yuzu::server::detail::normalize_bare_ip;
    // The gateway fills RegisterRequest.gateway_observed_peer with a BARE IP
    // (no gRPC scheme/port). Valid IPv4 passes through; IPv6 is lowercased so it
    // compares equal to an extract_peer_ip() value from the same address.
    CHECK(normalize_bare_ip("203.0.113.7") == "203.0.113.7");
    CHECK(normalize_bare_ip("10.0.0.1") == "10.0.0.1");
    CHECK(normalize_bare_ip("2001:DB8::1") == "2001:db8::1");
    CHECK(normalize_bare_ip("fe80::1%eth0") == "fe80::1%eth0");

    // Anything not a clean literal → empty, so the caller falls back to the
    // transport (gateway) IP rather than recording attacker-controlled junk.
    CHECK(normalize_bare_ip("").empty());
    CHECK(normalize_bare_ip("not-an-ip").empty());
    CHECK(normalize_bare_ip("999.1.1.1").empty());        // octet > 255
    CHECK(normalize_bare_ip("01.02.03.04").empty());      // leading-zero (non-canonical)
    CHECK(normalize_bare_ip("ipv4:1.2.3.4:80").empty());  // gRPC framing is NOT a bare IP
    CHECK(normalize_bare_ip("1.2.3.4 ; rm -rf").empty()); // no injection round-trips
}

// ── #1128 — NAT-aware peer-binding decision (evaluate_peer_binding) ─────────

TEST_CASE("evaluate_peer_binding: exact match short-circuits to ok (#1128)",
          "[agent_service][peer_mismatch][issue1128]") {
    using O = AgentServiceImpl::PeerBindingOutcome;
    // exact_ok=true means the strict check (or trusted-gateway) already passed —
    // no accommodation is consulted.
    CHECK(AgentServiceImpl::evaluate_peer_binding(true, "10.0.0.1", "10.0.0.1", false, {}) ==
          O::exact_ok);
    CHECK(AgentServiceImpl::evaluate_peer_binding(true, "10.0.0.1", "10.0.0.9", false, {}) ==
          O::exact_ok); // exact_ok is authoritative regardless of IP equality
    // gov QA SHOULD-2: a future bug that consulted CIDRs before exact_ok would
    // still pass the two assertions above (cidrs={} would short-circuit
    // ips_share_trusted_cidr to false). Pin the short-circuit with a non-empty
    // wide CIDR so the only way to reach O::exact_ok is the exact_ok=true gate.
    const std::vector<std::string> wide{"0.0.0.0/0"};
    CHECK(AgentServiceImpl::evaluate_peer_binding(true, "10.0.0.1", "8.8.8.8", false, wide) ==
          O::exact_ok);
}

// ── ADR-3011 — does the Subscribe peer prove the agent? (stream_identity_bound) ──

TEST_CASE("[stream_identity_bound] no identities is unbound: a plaintext listener and a TLS peer "
          "with no client certificate both reach here with nothing (ADR-3011)",
          "[agent_service][stream_identity_bound]") {
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound({}, "agent-1", false, false));
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound({}, "agent-1", true, true));
}

TEST_CASE("[stream_identity_bound] identities that do not contain the agent id are unbound "
          "(a mismatched certificate)",
          "[agent_service][stream_identity_bound]") {
    const std::vector<std::string> other{"agent-2", "yuzu://install/agent/agent-2"};
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound(other, "agent-1", false, false));
    // The match is exact: a prefix or a different case is a different identity.
    const std::vector<std::string> near{"agent-10", "AGENT-1"};
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound(near, "agent-1", false, false));
}

TEST_CASE("[stream_identity_bound] a matching identity the wired recognizer rejects is unbound "
          "(a foreign CA with a spoofed name)",
          "[agent_service][stream_identity_bound]") {
    const std::vector<std::string> ids{"agent-1"};
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound(ids, "agent-1", /*recognizer_wired=*/true,
                                                        /*recognised=*/false));
}

TEST_CASE("[stream_identity_bound] a matching identity with no recognizer wired, or one the "
          "recognizer accepts, is bound",
          "[agent_service][stream_identity_bound]") {
    const std::vector<std::string> ids{"host.example", "agent-1"};
    CHECK(AgentServiceImpl::stream_identity_bound(ids, "agent-1", false, false));
    CHECK(AgentServiceImpl::stream_identity_bound(ids, "agent-1", true, true));
}

TEST_CASE("[stream_identity_bound] an empty agent id is unbound", "[agent_service][stream_identity_bound]") {
    const std::vector<std::string> ids{"", "agent-1"};
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound(ids, "", false, false));
    CHECK_FALSE(AgentServiceImpl::stream_identity_bound({}, "", true, true));
}

TEST_CASE("evaluate_peer_binding: default (no accommodation) rejects a mismatch (#1128)",
          "[agent_service][peer_mismatch][issue1128]") {
    using O = AgentServiceImpl::PeerBindingOutcome;
    // Strict-by-default: no mTLS match, no trusted CIDR → a mismatch is reject.
    // This is the unchanged #826 behaviour and the cross-range replay guard.
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "10.0.0.1", "8.8.8.8", false, {}) ==
          O::reject);
    const std::vector<std::string> cidrs{"203.0.113.0/24"};
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "203.0.113.7", "8.8.8.8", false, cidrs) ==
          O::reject); // only one side in range → still reject
    // #1128 acceptance bar "cross-range replay rejected" pinned at the decision
    // layer: each IP sits in a DIFFERENT trusted range, so they share none →
    // reject (a sniffed session replayed from another trusted subnet loses).
    const std::vector<std::string> two{"203.0.113.0/24", "198.51.100.0/24"};
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "203.0.113.7", "198.51.100.7", false,
                                                  two) == O::reject);
}

TEST_CASE("evaluate_peer_binding: empty IP is always reject, accommodation cannot rescue (#1128)",
          "[agent_service][peer_mismatch][issue1128][issue826]") {
    using O = AgentServiceImpl::PeerBindingOutcome;
    const std::vector<std::string> cidrs{"0.0.0.0/0"};
    // #826: an empty extracted IP is a mismatch, never a wildcard — even with a
    // matching mTLS identity or an all-encompassing /0 trusted range.
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "", "10.0.0.1", true, cidrs) == O::reject);
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "10.0.0.1", "", true, cidrs) == O::reject);
}

TEST_CASE("evaluate_peer_binding: mTLS identity match downgrades to advisory (#1128)",
          "[agent_service][peer_mismatch][issue1128]") {
    using O = AgentServiceImpl::PeerBindingOutcome;
    // A verified, matching client identity is the stronger layer (#827/#1118),
    // so a multi-egress IP mismatch becomes advisory rather than reject.
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "10.0.0.1", "8.8.8.8",
                                                  /*client_identity_matches=*/true, {}) ==
          O::advisory_mtls);
    // mTLS takes precedence over CIDR when both would apply.
    const std::vector<std::string> cidrs{"0.0.0.0/0"};
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "10.0.0.1", "10.0.0.2", true, cidrs) ==
          O::advisory_mtls);
}

TEST_CASE("evaluate_peer_binding: shared trusted CIDR downgrades to advisory (#1128)",
          "[agent_service][peer_mismatch][issue1128]") {
    using O = AgentServiceImpl::PeerBindingOutcome;
    const std::vector<std::string> cidrs{"203.0.113.0/24", "2001:db8::/32"};
    // Legit multi-egress: both Register and Subscribe IPs in one declared range.
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "203.0.113.7", "203.0.113.200",
                                                  /*client_identity_matches=*/false, cidrs) ==
          O::advisory_nat_cidr);
    CHECK(AgentServiceImpl::evaluate_peer_binding(false, "2001:db8::1", "2001:db8:dead::beef", false,
                                                  cidrs) == O::advisory_nat_cidr);
}

TEST_CASE("AgentRegistry::note_trusted_gateway_peer round-trips, refuses empty",
          "[pg][agent_service][peer_mismatch][issue826]") {
    // The trusted-gateway set is the second leg of the #826 fix —
    // gateway-mode Subscribe is allowed if the peer IP was previously
    // noted via ProxyRegister. Empty IP must NEVER round-trip (would
    // recreate the bypass).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    h.registry.note_trusted_gateway_peer("10.0.0.1");
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.2"));

    // Empty is rejected on insert AND on lookup.
    h.registry.note_trusted_gateway_peer("");
    CHECK_FALSE(h.registry.is_trusted_gateway_peer(""));
    // The original entry survives — the empty insert was a no-op,
    // not an accidental clear.
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.1"));
}

TEST_CASE("AgentRegistry::is_trusted_gateway_peer holds multiple gateways",
          "[pg][agent_service][peer_mismatch][issue826]") {
    // A fleet may have multiple gateway nodes (load-balanced cluster).
    // Each gateway noted via ProxyRegister joins the trusted set; none
    // of them displaces another.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    h.registry.note_trusted_gateway_peer("10.0.0.1");
    h.registry.note_trusted_gateway_peer("10.0.0.2");
    h.registry.note_trusted_gateway_peer("::1");
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.2"));
    CHECK(h.registry.is_trusted_gateway_peer("::1"));
    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.3"));
}

// ── W1.3 R2 — trusted-gateway TTL + cap + gauge ────────────────────────────

TEST_CASE("AgentRegistry::is_trusted_gateway_peer evicts entries past TTL "
          "(W1.3 R2 / UP-3)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2]") {
    // UP-3: a stale entry (TTL elapsed) is no longer trusted. The lookup
    // returns false; the next note_trusted_gateway_peer sweeps it out of
    // the map.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    h.registry.note_trusted_gateway_peer("10.0.0.1");
    REQUIRE(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    REQUIRE(h.registry.trusted_gateway_peer_count() == 1);

    // Age past the TTL (1 h default) — push entries 2 h into the past.
    h.registry.expire_trusted_gateway_for_test(std::chrono::hours(2));

    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    // Map size unchanged until a new note triggers the sweep — the const
    // lookup path doesn't mutate.
    CHECK(h.registry.trusted_gateway_peer_count() == 1);

    // A fresh note from a DIFFERENT IP triggers the sweep that drops the
    // stale entry, then inserts the new one. Net size: 1 (not 2).
    h.registry.note_trusted_gateway_peer("10.0.0.2");
    CHECK(h.registry.trusted_gateway_peer_count() == 1);
    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.1"));
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.2"));
}

TEST_CASE("AgentRegistry::note_trusted_gateway_peer refreshes last_seen on repeat "
          "(W1.3 R2)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2]") {
    // A gateway that re-ProxyRegisters before TTL elapses keeps its trust
    // entry alive indefinitely. Test: insert → age to JUST shy of TTL →
    // re-insert → age another half-TTL → still trusted (would have
    // expired without the refresh).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    h.registry.note_trusted_gateway_peer("10.0.0.1");

    // Age to 45 min (still within 1 h TTL).
    h.registry.expire_trusted_gateway_for_test(std::chrono::minutes(45));
    REQUIRE(h.registry.is_trusted_gateway_peer("10.0.0.1"));

    // Refresh.
    h.registry.note_trusted_gateway_peer("10.0.0.1");

    // Age another 45 min — without the refresh, total would be 90 min
    // (past TTL). With the refresh, last_seen reset to ~now, so this is
    // only 45 min from refresh → still trusted.
    h.registry.expire_trusted_gateway_for_test(std::chrono::minutes(45));
    CHECK(h.registry.is_trusted_gateway_peer("10.0.0.1"));
}

TEST_CASE("AgentRegistry::note_trusted_gateway_peer caps map at kTrustedGatewayCap, "
          "evicts oldest first (W1.3 R2 / UP-2)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2]") {
    // UP-2: in a churn-heavy NAT environment the trusted set used to
    // grow unboundedly. The cap (1024) prevents memory DoS; oldest-first
    // eviction preserves trust for the most recent gateways.
    using yuzu::server::detail::AgentRegistry;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    // Fill to cap. We use distinct IPs to avoid the in-place refresh path.
    // Each insert is one steady_clock tick newer than the previous, so
    // "oldest" = the first IP inserted.
    for (std::size_t i = 0; i < AgentRegistry::kTrustedGatewayCap; ++i) {
        h.registry.note_trusted_gateway_peer("10.0." + std::to_string(i / 256) + "." +
                                             std::to_string(i % 256));
    }
    REQUIRE(h.registry.trusted_gateway_peer_count() == AgentRegistry::kTrustedGatewayCap);
    REQUIRE(h.registry.is_trusted_gateway_peer("10.0.0.0")); // first inserted

    // One more insert pushes the oldest entry out (not the new one, not a
    // middle one). Net size: cap, not cap+1.
    h.registry.note_trusted_gateway_peer("192.168.99.99");
    CHECK(h.registry.trusted_gateway_peer_count() == AgentRegistry::kTrustedGatewayCap);
    CHECK(h.registry.is_trusted_gateway_peer("192.168.99.99"));  // new entry kept
    CHECK_FALSE(h.registry.is_trusted_gateway_peer("10.0.0.0")); // oldest evicted
}

TEST_CASE("AgentRegistry::note_trusted_gateway_peer updates the Prometheus gauge "
          "(W1.3 R2)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2][metrics]") {
    // The yuzu_trusted_gateway_peer_set_size gauge reflects current map
    // size on every note + every sweep, so dashboards see real-time
    // health (rising under churn, falling as entries expire).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    auto current_gauge = [&]() {
        return h.metrics.gauge("yuzu_trusted_gateway_peer_set_size").value();
    };

    CHECK(current_gauge() == 0.0); // gauge unset → 0

    h.registry.note_trusted_gateway_peer("10.0.0.1");
    CHECK(current_gauge() == 1.0);

    h.registry.note_trusted_gateway_peer("10.0.0.2");
    h.registry.note_trusted_gateway_peer("10.0.0.3");
    CHECK(current_gauge() == 3.0);

    // Re-insert the same IP — refreshes last_seen, does not change size.
    h.registry.note_trusted_gateway_peer("10.0.0.1");
    CHECK(current_gauge() == 3.0);

    // Age all entries past TTL, then trigger a sweep via a fresh note —
    // gauge drops from 3 to 1 (3 expired + 1 new).
    h.registry.expire_trusted_gateway_for_test(std::chrono::hours(2));
    h.registry.note_trusted_gateway_peer("172.16.0.1");
    CHECK(current_gauge() == 1.0);
}

// ── W1.3 R2 — Fix #1 / UP-7 — trust-after-auth on ProxyRegister ────────────

TEST_CASE("ProxyRegister: failed enrollment (no token, no auto-approve) does NOT "
          "add the peer to the trusted set (W1.3 R2 / UP-7)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2][gateway]") {
    // UP-7 / sec-G MEDIUM-1: the trusted-peer noting used to fire BEFORE
    // the enrollment branches, with the rationale that even denied
    // proxies should contribute to gateway-trust discovery. That inverted
    // the trust model — any peer reaching :50055 with any payload became
    // trusted. The fix moves the noting to the post-`gw_enrolled:`
    // success path. With a fresh AuthManager and no auto-approve rules,
    // ProxyRegister falls into the "pending" branch (Tier 1 queue) and
    // returns without touching the trusted set.
    //
    // Note: context==nullptr in this test means the trust-noting branch
    // would skip even on success — what this test pins is structural:
    // the *pending* return doesn't add anything. The success-path counter-
    // example is the existing test
    // "AgentRegistry::note_trusted_gateway_peer round-trips, refuses empty"
    // which proves the helper itself is wired and reachable.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-pending");
    req.mutable_info()->set_hostname("host-pending");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.mutable_info()->set_agent_version("0.0.0-test");
    // No enrollment_token, no auto-approve rules → Tier 1 pending branch.

    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK_FALSE(resp.accepted());
    CHECK(resp.enrollment_status() == "pending");
    // The invariant under test: pending enrollment did not touch the
    // trusted set. (And the gauge stayed at 0.)
    CHECK(h.registry.trusted_gateway_peer_count() == 0);
    CHECK(h.metrics.gauge("yuzu_trusted_gateway_peer_set_size").value() == 0.0);
}

TEST_CASE("ProxyRegister: invalid enrollment token does NOT add the peer to the "
          "trusted set (W1.3 R2 / UP-7)",
          "[pg][agent_service][peer_mismatch][issue826][w1_3_r2][gateway]") {
    // Companion to the pending-branch test above — the denied-token
    // branch in ProxyRegister also returns early without crossing into
    // the trust-noting code. Pre-fix this branch would have already
    // recorded the peer.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-bad-token");
    req.mutable_info()->set_hostname("host-bad-token");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token("clearly-invalid-token");

    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK_FALSE(resp.accepted());
    CHECK(resp.enrollment_status() == "denied");
    CHECK(h.registry.trusted_gateway_peer_count() == 0);
}

// ── W1.3 R2 — Fix #3 / consistency MEDIUM-1 — shared peer_ip.hpp ───────────

TEST_CASE("peer_ip.hpp::extract_peer_ip matches AgentServiceImpl::extract_peer_ip "
          "byte-for-byte (W1.3 R2 / consistency MEDIUM-1)",
          "[agent_service][peer_mismatch][issue826][w1_3_r2]") {
    // The two former call sites in agent_service_impl.cpp and
    // gateway_service_impl.cpp now route through the shared free function
    // in peer_ip.hpp. The static member AgentServiceImpl::extract_peer_ip
    // is a thin shim retained for the existing test surface. Pin: both
    // entry points produce identical output on every shape gRPC can hand
    // back.
    using yuzu::server::detail::AgentServiceImpl;
    using yuzu::server::detail::extract_peer_ip;

    const std::string_view inputs[] = {
        "ipv4:1.2.3.4:5678", "ipv4:127.0.0.1:50051",
        "ipv6:[::1]:50051",  "ipv6:[2001:db8::1]:443",
        "unix:/tmp/sock",    "",
        "garbage",           "ipv6:no-brackets:8080",
        "ipv6:[unclosed",
    };

    for (auto in : inputs) {
        CHECK(AgentServiceImpl::extract_peer_ip(in) == extract_peer_ip(in));
    }
}

// ── W1.4 R2 / UP-H1 — agent_id length cap at handler entry ─────────────────

TEST_CASE("Register: rejects oversize agent_id with INVALID_ARGUMENT (W1.4 R2 / UP-H1)",
          "[pg][agent_service][register][w1_4_r2][up_h1]") {
    // The protobuf places no length constraint on agent_id and W1.4 PR1
    // audits the value verbatim. Without this cap, a presenter can supply
    // a 1 MiB agent_id and every downstream audit row carries it. Cap is
    // checked BEFORE any audit emission, mTLS check, or auth-mgr lookup
    // so attack traffic costs ~one strlen + counter increment.
    using yuzu::server::auth::kMaxAgentIdLength;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(std::string(kMaxAgentIdLength + 1, 'A'));
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    // Counter ticked with the right label.
    yuzu::Labels labels{{"reason", "length"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 1.0);
}

TEST_CASE("Register: rejects empty agent_id with INVALID_ARGUMENT (W1.4 R2 / UP-H1)",
          "[pg][agent_service][register][w1_4_r2][up_h1]") {
    // Empty agent_id is structurally invalid — every downstream code path
    // assumes a non-empty key (registry, audit principal, pending lookup).
    // Same metric / status as the oversize case.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("");
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    yuzu::Labels labels{{"reason", "length"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 1.0);
}

TEST_CASE("Register: rejects an agent_id with an embedded NUL with INVALID_ARGUMENT",
          "[pg][agent_service][register][failclosed]") {
    // libpq text binds are NUL-terminated C strings, so an id containing a NUL byte is refused
    // at the door with its own metric reason, and the length reason must NOT tick (a NUL id is
    // within the length bound).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(std::string("agent-a\0x", 9));
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", yuzu::Labels{{"reason", "nul"}})
              .value() == 1.0);
    CHECK(h.metrics
              .counter("yuzu_register_invalid_agent_id_total", yuzu::Labels{{"reason", "length"}})
              .value() == 0.0);
}

TEST_CASE("ProxyRegister: rejects an agent_id with an embedded NUL with INVALID_ARGUMENT",
          "[pg][agent_service][register][gateway][failclosed]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(std::string("agent-a\0x", 9));
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    yuzu::Labels labels{{"reason", "nul"}, {"source", "gateway_proxy"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 1.0);
    CHECK(h.registry.trusted_gateway_peer_count() == 0);
}

TEST_CASE("Register: logs a claimed agent_id with control bytes neutralised",
          "[pg][agent_service][register][failclosed]") {
    // The enrollment store rejects control bytes in an agent_id only after the claimed id has
    // reached Register, so the lines Register writes first must print it neutralised, never raw.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent x=1\nfake");
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    yuzu::test::LogCapture cap;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
    cap.stop();

    CHECK_FALSE(status.ok());
    CHECK(cap.text().find("agent_id refused by the enrollment store (control byte or ',') for "
                          "agent agent_x_1_fake") != std::string::npos);
    CHECK(cap.text().find("agent x=1") == std::string::npos);
}

TEST_CASE("ProxyRegister: logs a claimed agent_id with control bytes neutralised",
          "[pg][agent_service][register][gateway][failclosed]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent x=1\nfake");
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    yuzu::test::LogCapture cap;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
    cap.stop();

    CHECK_FALSE(status.ok());
    CHECK(cap.text().find("agent_id refused by the enrollment store (control byte or ',') for "
                          "agent agent_x_1_fake") != std::string::npos);
    CHECK(cap.text().find("agent x=1") == std::string::npos);
}

namespace {

apb::RegisterRequest make_register_request(const std::string& agent_id) {
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(agent_id);
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    return req;
}

double invalid_id_count(yuzu::MetricsRegistry& m, const char* reason, bool gateway) {
    yuzu::Labels labels{{"reason", reason}};
    if (gateway)
        labels.emplace_back("source", "gateway_proxy");
    return m.counter("yuzu_register_invalid_agent_id_total", labels).value();
}

} // namespace

// The length, NUL and charset refusals name the claimed id, neutralised, so an operator can tell
// which agent was refused; the raw form (space, '=', NUL) must never reach the line.
TEST_CASE("Register: the length, NUL and charset refusals log the claimed id neutralised",
          "[pg][agent_service][register][failclosed]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    struct Shape {
        std::string id;
        std::string line;   // the refusal text that must appear
        std::string folded; // the neutralised id that must follow it
        std::string raw;    // a raw fragment that must not appear
    };
    const std::vector<Shape> shapes{
        {"x y=" + std::string(300, 'A'), "agent_id length 304 (max 256, empty disallowed) for agent ",
         "x_y_AAAA", "x y="},
        {std::string("agent a\0x=1", 11), "agent_id contains an embedded NUL for agent ",
         "agent_a_x_1", "x=1"},
        {"agent a=1", "characters outside [A-Za-z0-9._:-] (or is only dots) for agent ",
         "agent_a_1", "a=1"},
    };
    for (const auto& sh : shapes) {
        INFO("line=" << sh.line);
        auto req = make_register_request(sh.id);
        apb::RegisterResponse resp;
        yuzu::test::LogCapture cap;
        auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
        cap.stop();
        CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
        CHECK(cap.text().find("Register rejected: ") != std::string::npos);
        CHECK(cap.text().find(sh.line + sh.folded) != std::string::npos);
        CHECK(cap.text().find(sh.raw) == std::string::npos);
        CHECK(yuzu::test::stray_control_bytes(cap.text()) == 0);
    }
}

TEST_CASE("ProxyRegister: the length, NUL and charset refusals log the claimed id neutralised",
          "[pg][agent_service][register][gateway][failclosed]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    struct Shape {
        std::string id;
        std::string line;
        std::string folded;
        std::string raw;
    };
    const std::vector<Shape> shapes{
        {"x y=" + std::string(300, 'A'),
         "agent_id length 304 (max 256, empty disallowed) for agent ", "x_y_AAAA", "x y="},
        {std::string("agent a\0x=1", 11), "agent_id contains an embedded NUL for agent ",
         "agent_a_x_1", "x=1"},
        {"agent a=1", "characters outside [A-Za-z0-9._:-] (or is only dots) for agent ",
         "agent_a_1", "a=1"},
    };
    for (const auto& sh : shapes) {
        INFO("line=" << sh.line);
        auto req = make_register_request(sh.id);
        apb::RegisterResponse resp;
        yuzu::test::LogCapture cap;
        auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
        cap.stop();
        CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
        CHECK(cap.text().find("ProxyRegister rejected: ") != std::string::npos);
        CHECK(cap.text().find(sh.line + sh.folded) != std::string::npos);
        CHECK(cap.text().find(sh.raw) == std::string::npos);
        CHECK(yuzu::test::stray_control_bytes(cap.text()) == 0);
    }
}

TEST_CASE("kRegisterInvalidAgentIdReasons is the closed reason set the seed function creates, "
          "idempotently",
          "[agent_service][register][metrics]") {
    // This proves only that the seed function creates exactly the documented reason set (direct
    // and gateway_proxy series, all at 0, with HELP/TYPE) and that seeding twice is harmless. It
    // does not look at the increment sites: the "Register increment sites only use the closed
    // reason set" case below reads their source text for that.
    const std::vector<std::string> expected{"length", "nul", "control", "charset"};
    const std::vector<std::string> actual(kRegisterInvalidAgentIdReasons.begin(),
                                          kRegisterInvalidAgentIdReasons.end());
    CHECK(actual == expected);

    // The REAL seed function ServerImpl calls at construction: a pre-seeded series reads 0 and is
    // the same series a later rejection increments, and the family carries its HELP/TYPE lines.
    yuzu::MetricsRegistry m;
    yuzu::server::seed_register_invalid_agent_id_series(m);
    const auto text = m.serialize();
    CHECK(text.find("# HELP yuzu_register_invalid_agent_id_total ") != std::string::npos);
    CHECK(text.find("# TYPE yuzu_register_invalid_agent_id_total counter") != std::string::npos);
    for (const auto& reason : expected) {
        CHECK(text.find("yuzu_register_invalid_agent_id_total{reason=\"" + reason + "\"} 0") !=
              std::string::npos);
        CHECK(text.find("yuzu_register_invalid_agent_id_total{reason=\"" + reason +
                        "\",source=\"gateway_proxy\"} 0") != std::string::npos);
    }

    // Idempotent: a second seed neither throws nor changes the exposition.
    yuzu::server::seed_register_invalid_agent_id_series(m);
    CHECK(m.serialize() == text);
}

namespace {
std::string read_server_source(const char* name) {
    std::ifstream in(std::filesystem::path(YUZU_SERVER_SRC_DIR) / name, std::ios::binary);
    REQUIRE(in.is_open());
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// Every `"reason", "<x>"` literal passed to yuzu_register_invalid_agent_id_total in `src`.
// Tolerant of whitespace and line breaks between the tokens.
std::vector<std::string> register_invalid_id_reasons(const std::string& src) {
    static const std::regex re(
        R"re(yuzu_register_invalid_agent_id_total"\s*,\s*\{\{\s*"reason"\s*,\s*"([^"]*)")re");
    std::vector<std::string> out;
    for (std::sregex_iterator it(src.begin(), src.end(), re), end; it != end; ++it)
        out.push_back((*it)[1].str());
    return out;
}
} // namespace

TEST_CASE("Register increment sites only use the closed reason set, and ServerImpl still seeds it",
          "[agent_service][register][metrics]") {
#ifndef YUZU_SERVER_SRC_DIR
#error "YUZU_SERVER_SRC_DIR must be injected by tests/meson.build."
#endif
    // Wiring pin: the seed function above is only useful while server.cpp still calls it.
    // The pin is the exact call spelling, counted after every `/* ... */` block and every `//`
    // line remainder is removed in one left-to-right pass (whichever comment opener comes first
    // wins, so a `/*` inside a line comment opens nothing), so a commented-out call, a trailing
    // comment and a prose mention in a block or line comment do not satisfy it. The call text
    // contains no quote or slash, so a plain strip is enough. The limits: the strip is not
    // string-literal aware (a `//` or `/*` inside a string literal removes text that is code),
    // and it does not see preprocessor exclusion (`#if 0`), so a call inside a disabled region
    // still counts. The first limit already applies to server.cpp: the literal "/scim/v2/*" near
    // the SCIM request counter opens a phantom block comment that removes a stretch of real code
    // after it, so a duplicate call placed there would not be counted (the pin around the real
    // call, which is far from that stretch, is unaffected).
    {
        const std::string raw_src = read_server_source("server.cpp");
        std::string server_src;
        server_src.reserve(raw_src.size());
        for (std::size_t i = 0; i < raw_src.size();) {
            if (raw_src.compare(i, 2, "/*") == 0) {
                const auto close = raw_src.find("*/", i + 2);
                if (close == std::string::npos)
                    break;
                i = close + 2;
                server_src += ' ';
            } else if (raw_src.compare(i, 2, "//") == 0) {
                const auto eol = raw_src.find('\n', i);
                if (eol == std::string::npos)
                    break;
                i = eol;
            } else {
                server_src += raw_src[i++];
            }
        }
        const std::string call = "seed_register_invalid_agent_id_series(metrics_)";
        std::size_t live_calls = 0;
        for (auto pos = server_src.find(call); pos != std::string::npos;
             pos = server_src.find(call, pos + 1))
            ++live_calls;
        CHECK(live_calls == 1);
    }

    // A reason literal added at an increment site without being added to
    // kRegisterInvalidAgentIdReasons would be absent from a healthy scrape.
    for (const char* file : {"agent_service_impl.cpp", "gateway_service_impl.cpp"}) {
        INFO("file=" << file);
        const auto reasons = register_invalid_id_reasons(read_server_source(file));
        // Floor: the regex must still see the four increment sites, or this passes vacuously.
        CHECK(reasons.size() >= kRegisterInvalidAgentIdReasons.size());
        for (const auto& r : reasons) {
            INFO("reason=" << r);
            CHECK(std::find(kRegisterInvalidAgentIdReasons.begin(),
                            kRegisterInvalidAgentIdReasons.end(),
                            r) != kRegisterInvalidAgentIdReasons.end());
        }
    }
}

namespace {
// Occurrences of `needle` in `src`.
std::size_t count_occurrences(const std::string& src, const std::string& needle) {
    std::size_t n = 0;
    for (auto pos = src.find(needle); pos != std::string::npos; pos = src.find(needle, pos + 1))
        ++n;
    return n;
}

// Occurrences of the argument comment `/*enforce_new_id_charset=*/true` (whitespace tolerant).
std::size_t count_charset_flag_true(const std::string& src) {
    static const std::regex re(R"re(/\*\s*enforce_new_id_charset\s*=\s*\*/\s*true\b)re");
    return static_cast<std::size_t>(std::distance(
        std::sregex_iterator(src.begin(), src.end(), re), std::sregex_iterator()));
}
} // namespace

TEST_CASE("Register and ProxyRegister pass enforce_new_id_charset=true at every row-creating write",
          "[agent_service][register][agent_id_charset]") {
    // The flag defaults to false in the store API, so a production door that forgets it would
    // silently re-create a bad-charset row. Each handler has exactly three row-creating enrollment
    // writes (token claim, auto-approve, pending queue) and every one passes true.
    for (const char* file : {"agent_service_impl.cpp", "gateway_service_impl.cpp"}) {
        INFO("file=" << file);
        const auto src = read_server_source(file);
        CHECK(count_occurrences(src, "auth_mgr_.consume_and_enroll(") == 1);
        CHECK(count_occurrences(src, "auth_mgr_.ensure_enrolled(") == 1);
        CHECK(count_occurrences(src, "auth_mgr_.add_pending_agent(") == 1);
        // The store's own spelling of the pending-queue write: a handler never calls it directly.
        CHECK(count_occurrences(src, "add_pending(") == 0);
        CHECK(count_charset_flag_true(src) == 3);
    }

    // No other source under server/core/src reaches those writes. The two handlers above are the
    // only callers; auth.cpp and auth_db.cpp hold the wrapper and store definitions (the headers
    // that declare them live under server/core/include, outside this tree). The walk is recursive
    // over .cpp, .hpp and .h, so a new registration door in a new file or a subdirectory such as
    // pg/ fails here instead of needing someone to extend a list. The count is of raw text, with
    // no comment or literal handling: a hand-written lexer can desynchronise (an odd quote in a raw
    // string or a preprocessor line) and then HIDE a real call, which is the wrong direction for a
    // guard. A name mentioned in a comment therefore also fails; exclude that file by name above
    // with a one-line reason.
    std::size_t scanned = 0;
    std::size_t scanned_in_subdir = 0;
    std::size_t scanned_headers = 0;
    const std::filesystem::path root{YUZU_SERVER_SRC_DIR};
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file())
            continue;
        const auto ext = entry.path().extension().string();
        if (ext != ".cpp" && ext != ".hpp" && ext != ".h")
            continue;
        const auto rel = entry.path().lexically_relative(root).generic_string();
        if (rel == "agent_service_impl.cpp" || rel == "gateway_service_impl.cpp" ||
            rel == "auth.cpp" || rel == "auth_db.cpp")
            continue;
        INFO("file=" << rel);
        const auto src = read_server_source(rel.c_str());
        CHECK(count_occurrences(src, "consume_and_enroll(") == 0);
        CHECK(count_occurrences(src, "ensure_enrolled(") == 0);
        CHECK(count_occurrences(src, "add_pending_agent(") == 0);
        // The AuthDB method spelling of the same write (the only definition and the only call are
        // in the two excluded files; no other file under server/core/src mentions it).
        CHECK(count_occurrences(src, "add_pending(") == 0);
        ++scanned;
        if (rel.find('/') != std::string::npos)
            ++scanned_in_subdir;
        if (ext != ".cpp")
            ++scanned_headers;
    }
    // Guard against a wrong directory or an empty glob passing vacuously. The tree held about 809
    // scanned files when this was written (the floor sits well below that), and the walk must
    // have reached both a subdirectory and a header.
    CHECK(scanned > 450);
    CHECK(scanned_in_subdir > 0);
    CHECK(scanned_headers > 0);
}

TEST_CASE("Register: an agent_id with a control byte the door lets through is counted as "
          "reason=control and logged at warn, not as a store outage",
          "[pg][agent_service][register][failclosed][control_id]") {
    // A control byte other than NUL passes the door (length ok, no NUL) and is refused by the
    // enrollment store's id check (StoreError::InvalidInput). That is caller input, so it must
    // not read as a store failure: warn level, its own metric reason, same INVALID_ARGUMENT.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    auto req = make_register_request("a\tb");
    apb::RegisterResponse resp;
    yuzu::test::LogCapture cap;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
    cap.stop();

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    CHECK(status.error_message() == "invalid enrollment request");
    CHECK(invalid_id_count(h.metrics, "control", false) == 1.0);
    CHECK(invalid_id_count(h.metrics, "length", false) == 0.0);
    CHECK(invalid_id_count(h.metrics, "nul", false) == 0.0);
    CHECK(invalid_id_count(h.metrics, "charset", false) == 0.0);
    const std::string text = cap.text();
    CHECK(text.find("[warning] Register rejected: agent_id refused by the enrollment store") !=
          std::string::npos);
    CHECK(text.find("status read failed") == std::string::npos);
    CHECK(text.find("[error]") == std::string::npos);
    CHECK(text.find('\t') == std::string::npos);
}

TEST_CASE("ProxyRegister: an agent_id with a control byte the door lets through is counted as "
          "reason=control and logged at warn, not as a store outage",
          "[pg][agent_service][register][gateway][failclosed][control_id]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    auto req = make_register_request("a\tb");
    apb::RegisterResponse resp;
    yuzu::test::LogCapture cap;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
    cap.stop();

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    CHECK(status.error_message() == "invalid enrollment request");
    CHECK(invalid_id_count(h.metrics, "control", true) == 1.0);
    CHECK(invalid_id_count(h.metrics, "length", true) == 0.0);
    CHECK(invalid_id_count(h.metrics, "nul", true) == 0.0);
    CHECK(invalid_id_count(h.metrics, "charset", true) == 0.0);
    // The direct-Register series (no source label) did not move.
    CHECK(invalid_id_count(h.metrics, "control", false) == 0.0);
    const std::string text = cap.text();
    CHECK(text.find("[warning] [gateway] ProxyRegister rejected: agent_id refused by the "
                    "enrollment store") != std::string::npos);
    CHECK(text.find("status read failed") == std::string::npos);
    CHECK(text.find("[error]") == std::string::npos);
    CHECK(text.find('\t') == std::string::npos);
    CHECK(h.registry.trusted_gateway_peer_count() == 0);
}

TEST_CASE("Register and ProxyRegister: a genuine enrollment store failure still logs the "
          "error-level status read failure and moves no invalid-id series",
          "[pg][agent_service][register][gateway][failclosed][control_id]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    // No store attached: get_pending_status fails with StoreError::Unavailable (not InvalidInput).
    h.auth_mgr.set_auth_db(nullptr);

    auto req = make_register_request("good-agent-1");
    apb::RegisterResponse resp;
    yuzu::test::LogCapture cap;
    auto direct = h.svc.Register(/*context=*/nullptr, &req, &resp);
    auto proxied = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
    cap.stop();

    CHECK(direct.error_code() == grpc::StatusCode::UNAVAILABLE);
    CHECK(proxied.error_code() == grpc::StatusCode::UNAVAILABLE);
    const std::string text = cap.text();
    CHECK(text.find("[error] Register: enrollment status read failed for agent good-agent-1") !=
          std::string::npos);
    CHECK(text.find("[error] [gateway] Register: enrollment status read failed for agent "
                    "good-agent-1") != std::string::npos);
    CHECK(text.find("refused by the enrollment store") == std::string::npos);
    for (const char* reason : {"control", "length", "nul", "charset"}) {
        INFO("reason=" << reason);
        CHECK(invalid_id_count(h.metrics, reason, false) == 0.0);
        CHECK(invalid_id_count(h.metrics, reason, true) == 0.0);
    }
}

TEST_CASE("CheckForUpdate: logs a claimed agent_id and version with control bytes neutralised",
          "[pg][agent_service][ota][failclosed]") {
    // With the positive-identity gate off (the default) the agent_id on an OTA request is whatever
    // the caller sent, so the success-path line must print it neutralised, never raw.
    // DownloadUpdate's matching line is a server-streaming handler that cannot be driven without a
    // live gRPC server (see test_ota_download_bound.cpp), so it is held by the log-injection
    // tripwire instead.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    yuzu::test::TempDir update_dir{"yuzu_test_agent_service_ota-"};
    std::filesystem::create_directories(update_dir.path);
    yuzu::server::UpdateRegistry reg{pool, update_dir.path};
    REQUIRE(reg.is_open());

    yuzu::server::UpdatePackage pkg;
    pkg.platform = "linux";
    pkg.arch = "x86_64";
    pkg.version = "9.9.9";
    pkg.sha256 = "aabbccdd";
    pkg.filename = "yuzu-agent-9.9.9-x86_64-linux";
    pkg.mandatory = false;
    pkg.rollout_pct = 100;
    pkg.uploaded_at = "2025-01-01T00:00:00Z";
    pkg.file_size = 1024;
    REQUIRE(reg.upsert_package(pkg));
    h.svc.set_update_registry(&reg);

    apb::CheckForUpdateRequest req;
    req.set_agent_id("agent x=1\nfake");
    req.set_current_version("0.0.1 ver=2\nfake");
    req.mutable_platform()->set_os("linux");
    req.mutable_platform()->set_arch("x86_64");

    apb::CheckForUpdateResponse resp;
    grpc::ServerContext ctx;
    yuzu::test::LogCapture cap;
    auto status = h.svc.CheckForUpdate(&ctx, &req, &resp);
    cap.stop();
    // `reg` is destroyed before `h.svc`, which holds a raw pointer to it.
    h.svc.set_update_registry(nullptr);

    REQUIRE(status.ok());
    CHECK(resp.update_available());
    CHECK(cap.text().find("CheckForUpdate: agent agent_x_1_fake v0.0.1_ver_2_fake -> v9.9.9") !=
          std::string::npos);
    CHECK(cap.text().find("agent x=1") == std::string::npos);
}

TEST_CASE("ProxyRegister: rejects oversize agent_id with INVALID_ARGUMENT (W1.4 R2 / UP-H1)",
          "[pg][agent_service][register][gateway][w1_4_r2][up_h1]") {
    // Mirror of the direct-Register path. ProxyRegister carries the same
    // attack surface — the gateway proxies the agent's RegisterRequest
    // unmodified, so an attacker who controls the agent payload can
    // present an oversize agent_id here too. Source label on the metric
    // discriminates gateway-proxied attacks from direct-connect ones.
    using yuzu::server::auth::kMaxAgentIdLength;
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(std::string(kMaxAgentIdLength + 1, 'B'));
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");

    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
    yuzu::Labels labels{{"reason", "length"}, {"source", "gateway_proxy"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 1.0);
    // Trusted-peer set untouched — the early-reject path never reaches
    // the post-success note_trusted_gateway_peer call.
    CHECK(h.registry.trusted_gateway_peer_count() == 0);
}

// ── agent_id charset gate: NEW ids only; ids already in the store are exempt ──

namespace {
apb::RegisterRequest make_plain_register(const std::string& agent_id) {
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(agent_id);
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    return req;
}
const std::vector<std::string> kBadNewAgentIds = {
    "./bulk-approve?", "../auto-approve/mode?", "a/b", "..", ".", "x?y", "a b", "a#b", "%2e%2e",
    "caf\xC3\xA9",     "a\"b",                 "a;b",
};
} // namespace

TEST_CASE("Register: a NEW agent_id outside [A-Za-z0-9._:-] (or dot-only) is refused and never queued",
          "[pg][agent_service][register][agent_id_charset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    double expected = 0;
    for (const auto& id : kBadNewAgentIds) {
        INFO("id=" << id);
        auto req = make_plain_register(id);
        apb::RegisterResponse resp;
        auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
        CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
        CHECK_FALSE(resp.accepted());
        ++expected;
        yuzu::Labels labels{{"reason", "charset"}};
        CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == expected);
        // Nothing was written: the id is not in the pending queue.
        auto st = h.auth_mgr.get_pending_status(id);
        REQUIRE(st.has_value());
        CHECK_FALSE(st->has_value());
    }
}

TEST_CASE("Register: a comma or control byte in an id is still refused by the store read",
          "[pg][agent_service][register][agent_id_charset]") {
    // Not the charset gate: the enrollment store rejects these outright (audit-unsafe bytes),
    // so the handler never reaches the gate. Pinned so a refactor cannot let them through.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    for (const std::string id : {std::string("a,b"), std::string("a\nb"), std::string("a\0b", 3)}) {
        auto req = make_plain_register(id);
        apb::RegisterResponse resp;
        auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
        CHECK_FALSE(status.ok());
        CHECK_FALSE(resp.accepted());
    }
}

TEST_CASE("Register: the agent's own UUID and hostname-style ids are accepted as new ids",
          "[pg][agent_service][register][agent_id_charset]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    for (const std::string id : {"550e8400-e29b-41d4-a716-446655440000", "host-01.example.com",
                                 "san-test-agent", "node_7:50051"}) {
        INFO("id=" << id);
        auto req = make_plain_register(id);
        req.set_enrollment_token(mint_enrollment_token(h.auth_mgr, "t", 0, std::chrono::hours(1)));
        apb::RegisterResponse resp;
        auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
        CHECK(status.ok());
        CHECK(resp.accepted());
    }
    yuzu::Labels labels{{"reason", "charset"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 0.0);
}

TEST_CASE("Register: an id already in the store with unusual characters is never locked out",
          "[pg][agent_service][register][agent_id_charset][legacy]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    // Rows created before the charset gate existed: pending, approved and denied.
    const std::string pending_id = "legacy/pending id";
    const std::string approved_id = "legacy\\approved?";
    const std::string denied_id = "..";
    for (const auto* id : {&pending_id, &approved_id, &denied_id})
        REQUIRE(h.auth_mgr.add_pending_agent(*id, "h", "linux", "x86_64", "1").value());
    REQUIRE(h.auth_mgr.approve_pending_agent(approved_id, "admin").value() == PendingTransitionOutcome::changed);
    REQUIRE(h.auth_mgr.deny_pending_agent(denied_id, "admin").value() == PendingTransitionOutcome::changed);

    auto run = [&](const std::string& id, apb::RegisterResponse& resp) {
        auto req = make_plain_register(id);
        return h.svc.Register(/*context=*/nullptr, &req, &resp);
    };
    {
        apb::RegisterResponse resp;
        CHECK(run(pending_id, resp).ok()); // answered "still awaiting", not INVALID_ARGUMENT
        CHECK_FALSE(resp.accepted());
        CHECK(resp.enrollment_status() == "pending");
    }
    {
        apb::RegisterResponse resp;
        CHECK(run(approved_id, resp).ok());
        CHECK(resp.accepted()); // already-enrolled agent with an unusual id still registers
    }
    {
        apb::RegisterResponse resp;
        CHECK(run(denied_id, resp).ok());
        CHECK_FALSE(resp.accepted());
        CHECK(resp.enrollment_status() == "denied");
    }
    yuzu::Labels labels{{"reason", "charset"}};
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == 0.0);
}

TEST_CASE("ProxyRegister: the same charset gate, new ids only, with the gateway_proxy label",
          "[pg][agent_service][register][gateway][agent_id_charset]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    double expected = 0;
    for (const auto& id : kBadNewAgentIds) {
        INFO("id=" << id);
        auto req = make_plain_register(id);
        apb::RegisterResponse resp;
        auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
        CHECK(status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
        ++expected;
        yuzu::Labels labels{{"reason", "charset"}, {"source", "gateway_proxy"}};
        CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", labels).value() == expected);
        auto st = h.auth_mgr.get_pending_status(id);
        REQUIRE(st.has_value());
        CHECK_FALSE(st->has_value());
    }

    // An id the store already holds keeps working through the gateway.
    const std::string legacy_id = "legacy/enrolled";
    REQUIRE(h.auth_mgr.add_pending_agent(legacy_id, "h", "linux", "x86_64", "1").value());
    REQUIRE(h.auth_mgr.approve_pending_agent(legacy_id, "admin").value() == PendingTransitionOutcome::changed);
    auto req = make_plain_register(legacy_id);
    apb::RegisterResponse resp;
    CHECK(gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp).ok());
    CHECK(resp.accepted());
}

// ── charset gate vs a legacy row that vanishes between the handler's read and its write ──
//
// The handler reads the status once and gates only an ABSENT id. A legacy bad-charset row
// that exists at that read and is gone at the write would otherwise be re-created by the
// row-creating write. The race is made deterministic with a row lock: a side connection locks
// the legacy row (a plain status read is MVCC and still sees it), the handler's write queues on
// that lock, and only then does the side connection delete the row and commit, so the write
// finds no row and takes its INSERT arm.
namespace {

struct VanishingRowOutcome {
    grpc::Status status;
    bool write_was_queued{false};
};

template <class Call>
VanishingRowOutcome run_with_row_vanishing_before_write(const std::string& dsn,
                                                        const std::string& agent_id, Call&& call) {
    yuzu::server::pg::PgConn side{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(side.get()) == CONNECTION_OK);
    const char* params[1] = {agent_id.c_str()};
    auto exec = [&](const char* sql, int n = 0) {
        yuzu::server::pg::PgResult r{
            PQexecParams(side.get(), sql, n, nullptr, n ? params : nullptr, nullptr, nullptr, 0)};
        return r.status();
    };
    REQUIRE(exec("BEGIN") == PGRES_COMMAND_OK);
    REQUIRE(exec("SELECT 1 FROM auth.pending_agents WHERE agent_id = $1 FOR UPDATE", 1) ==
            PGRES_TUPLES_OK);

    VanishingRowOutcome out;
    std::thread worker([&] { out.status = call(); });
    // If anything below throws before the explicit join (only an allocation failure can), the
    // worker is still parked on the row lock this side connection holds, so release the lock
    // first and then join; a bare joinable std::thread destructor would std::terminate.
    struct JoinOnExit {
        std::thread& t;
        PGconn* c;
        ~JoinOnExit() {
            if (t.joinable()) {
                yuzu::server::pg::PgResult rollback{PQexec(c, "ROLLBACK")};
                t.join();
            }
        }
    } join_on_exit{worker, side.get()};
    out.write_was_queued =
        yuzu::test::wait_for_pg_lock_waiter(dsn, "%INSERT INTO auth.pending_agents%");
    // Release the lock whether or not the waiter was seen, so the worker always unblocks. The
    // worker is joinable from here until join(), and a throwing REQUIRE in that span would
    // std::terminate the binary, so the statuses are only captured here and asserted after
    // the join. A failed DELETE aborts the transaction, so COMMIT then rolls it back, which
    // releases the row lock all the same.
    const auto delete_status = exec("DELETE FROM auth.pending_agents WHERE agent_id = $1", 1);
    const auto commit_status = exec("COMMIT");
    worker.join();
    REQUIRE(delete_status == PGRES_COMMAND_OK);
    REQUIRE(commit_status == PGRES_COMMAND_OK);
    return out;
}

std::string count_scalar(const std::string& dsn, const char* sql, const std::string& id = {}) {
    yuzu::server::pg::PgConn c{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(c.get()) == CONNECTION_OK);
    const char* params[1] = {id.c_str()};
    yuzu::server::pg::PgResult r{PQexecParams(c.get(), sql, id.empty() ? 0 : 1, nullptr,
                                              id.empty() ? nullptr : params, nullptr, nullptr, 0)};
    REQUIRE(r.status() == PGRES_TUPLES_OK);
    return PQgetvalue(r.get(), 0, 0);
}

} // namespace

TEST_CASE("Register and ProxyRegister: a legacy bad-charset row removed after the read is not "
          "re-created, whichever write path runs",
          "[pg][agent_service][register][gateway][agent_id_charset][race][5513]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    // So the enrollment-store degrade counter is observable below.
    h.auth_mgr.set_metrics_registry(&h.metrics);
    const std::string dsn = h.auth_db.dsn();
    const std::string kCharsetMessage =
        "agent_id may only contain letters, digits, '.', '_', ':' and '-'";

    // The `add_pending` (pending-queue) handler mapping of `CharsetRefused` is deliberately
    // not driven here: the window it would need is the handler's second status read, and no
    // row lock can park a handler between two reads. The store-level `add_pending` case in
    // test_auth_db_pg.cpp pins the refusal itself.
    enum class Path { token, auto_approve };
    for (const bool via_gateway : {false, true}) {
        for (const Path path : {Path::token, Path::auto_approve}) {
            const std::string id = std::string("legacy ") + (via_gateway ? "gw " : "direct ") +
                                   (path == Path::token ? "token" : "auto");
            INFO("id=" << id << " gateway=" << via_gateway
                       << " path=" << (path == Path::token ? "token" : "auto_approve"));
            REQUIRE(h.auth_mgr.add_pending_agent(id, "h", "linux", "x86_64", "1").value());

            auto req = make_plain_register(id);
            if (path == Path::token) {
                req.set_enrollment_token(
                    mint_enrollment_token(h.auth_mgr, "t", 0, std::chrono::hours(1)));
            } else {
                // The request hostname is "host"; an exact hostname rule approves it.
                REQUIRE(h.auto_approve.add_rule(
                    {yuzu::server::auth::AutoApproveRuleType::hostname_glob, "host", "race", true}));
            }

            apb::RegisterResponse resp;
            const auto out = run_with_row_vanishing_before_write(dsn, id, [&] {
                return via_gateway ? gateway_svc.ProxyRegister(nullptr, &req, &resp)
                                   : h.svc.Register(nullptr, &req, &resp);
            });

            CHECK(out.write_was_queued);
            // The same refusal the door gives a new bad-charset id.
            CHECK(out.status.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
            CHECK(out.status.error_message() == kCharsetMessage);
            CHECK_FALSE(resp.accepted());
            // Nothing created, no token use consumed.
            auto st = h.auth_mgr.get_pending_status(id);
            REQUIRE(st.has_value());
            CHECK_FALSE(st->has_value());
            if (path == Path::token) {
                // Every token minted so far is unused: the refused claim rolled back.
                CHECK(count_scalar(dsn, "SELECT coalesce(sum(use_count), 0) FROM "
                                        "auth.enrollment_tokens") == "0");
            }
            // Cleared so the next iteration's auto-approve rule is the only one.
            if (path == Path::auto_approve)
                REQUIRE(h.auto_approve.remove_rule(0).status ==
                        yuzu::server::auth::RuleEdit::Status::ok);
        }
    }

    // Counted as reason=charset on each surface, once per refusal (two paths each).
    CHECK(h.metrics.counter("yuzu_register_invalid_agent_id_total", {{"reason", "charset"}}).value() ==
          2.0);
    CHECK(h.metrics
              .counter("yuzu_register_invalid_agent_id_total",
                       {{"reason", "charset"}, {"source", "gateway_proxy"}})
              .value() == 2.0);
    CHECK(count_scalar(dsn, "SELECT count(*) FROM auth.pending_agents") == "0");

    // A charset refusal is caller input, not a store outage: the enrollment-store degrade
    // counter must not move. Only the ensure_enrolled series can catch a regression of the
    // exclusion (its refusal is a StoreError); the token path reports the refusal as a value
    // (Kind::charset_refused), so its zero is a plain regression guard.
    for (const char* op : {"consume", "ensure_enrolled"}) {
        for (const char* reason : {"no_store", "pool_acquire_timeout", "query_error"}) {
            INFO("op=" << op << " reason=" << reason);
            CHECK(h.metrics
                      .counter("yuzu_auth_enrollment_store_degrade_total",
                               {{"op", op}, {"reason", reason}})
                      .value() == 0.0);
        }
    }
}

TEST_CASE("enrollment_store_status: caller-input refusals are INVALID_ARGUMENT, outages UNAVAILABLE",
          "[agent_service][agent_id_charset][enrollment]") {
    using yuzu::server::StoreError;
    using yuzu::server::enrollment_store_status;
    CHECK(enrollment_store_status(StoreError::InvalidInput).error_code() ==
          grpc::StatusCode::INVALID_ARGUMENT);
    CHECK(enrollment_store_status(StoreError::CharsetRefused).error_code() ==
          grpc::StatusCode::INVALID_ARGUMENT);
    CHECK(enrollment_store_status(StoreError::Unavailable).error_code() ==
          grpc::StatusCode::UNAVAILABLE);
    CHECK(enrollment_store_status(StoreError::QueryFailed).error_code() ==
          grpc::StatusCode::UNAVAILABLE);
}

TEST_CASE("is_valid_new_agent_id: the charset table", "[agent_service][agent_id_charset]") {
    using yuzu::server::auth::is_valid_new_agent_id;
    using yuzu::server::auth::kMaxAgentIdLength;
    CHECK(is_valid_new_agent_id("550e8400-e29b-41d4-a716-446655440000"));
    CHECK(is_valid_new_agent_id("host.example.com"));
    CHECK(is_valid_new_agent_id("a_b:c-d.e"));
    CHECK(is_valid_new_agent_id("a.."));
    CHECK(is_valid_new_agent_id("..a"));
    CHECK(is_valid_new_agent_id(std::string(kMaxAgentIdLength, 'a')));
    CHECK_FALSE(is_valid_new_agent_id(std::string(kMaxAgentIdLength + 1, 'a')));
    CHECK_FALSE(is_valid_new_agent_id(""));
    CHECK_FALSE(is_valid_new_agent_id("."));
    CHECK_FALSE(is_valid_new_agent_id(".."));
    CHECK_FALSE(is_valid_new_agent_id("..."));
    CHECK_FALSE(is_valid_new_agent_id("a/b"));
    CHECK_FALSE(is_valid_new_agent_id("a b"));
    CHECK_FALSE(is_valid_new_agent_id("a?b"));
    CHECK_FALSE(is_valid_new_agent_id("a#b"));
    CHECK_FALSE(is_valid_new_agent_id("a%b"));
    CHECK_FALSE(is_valid_new_agent_id("a,b"));
    CHECK_FALSE(is_valid_new_agent_id("a;b"));
    CHECK_FALSE(is_valid_new_agent_id("a\\b"));
    CHECK_FALSE(is_valid_new_agent_id("caf\xC3\xA9"));
    CHECK_FALSE(is_valid_new_agent_id(std::string("a\0b", 3)));
    CHECK_FALSE(is_valid_new_agent_id("a\nb"));
}

// ── PR5d — ProxyRegister issues a per-agent cert through the gateway ────────
//
// The boot-test gap: a gateway-enrolled agent registered fine but never got a
// per-agent client cert (only the direct AgentServiceImpl::Register signed the
// CSR). ProxyRegister now mirrors the direct path — when a CSR is present and a
// signer is wired, it returns issued_certificate/issued_ca_chain on the same
// verbatim-relayed RegisterResponse. These pin the four branches.

namespace {
// Drive a successful gateway enrollment (valid token) so ProxyRegister reaches
// the gw_enrolled issuance block, with `agent_id` carried.
apb::RegisterRequest make_gw_register(yuzu::server::auth::AuthManager& auth_mgr,
                                      const std::string& agent_id, const std::string& csr_pem) {
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(agent_id);
    req.mutable_info()->set_hostname("gw-host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(mint_enrollment_token(auth_mgr, "test", 0, std::chrono::hours(1)));
    if (!csr_pem.empty())
        req.set_csr_pem(csr_pem);
    return req;
}
} // namespace

TEST_CASE("ProxyRegister: a wired signer issues a per-agent cert for a gateway-enrolled agent",
          "[pg][agent_service][register][gateway][pki][pr5d]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    int calls = 0;
    std::string seen_csr, seen_id;
    auto seen_src = yuzu::server::CertIssuanceSource::Direct; // sentinel ≠ expected
    gateway_svc.set_agent_cert_signer(
        [&](const std::string& csr, const std::string& id,
            yuzu::server::CertIssuanceSource src)
            -> std::optional<std::pair<std::string, std::string>> {
            ++calls;
            seen_csr = csr;
            seen_id = id;
            seen_src = src;
            return std::make_pair("LEAF-PEM-for-" + id, "CHAIN-PEM");
        });

    auto req = make_gw_register(h.auth_mgr, "agent-gw-1", "FAKE-CSR");
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(resp.accepted());
    CHECK(resp.enrollment_status() == "enrolled");
    CHECK(calls == 1);
    CHECK(seen_csr == "FAKE-CSR");          // the agent's CSR reached the signer
    CHECK(seen_id == "agent-gw-1");          // bound to the registering agent_id
    // #1290: the gateway path tags issuance gateway_proxy so the ca.cert.issued
    // audit (minted inside sign_agent_csr) is forensically attributable.
    CHECK(seen_src == yuzu::server::CertIssuanceSource::GatewayProxy);
    CHECK(resp.issued_certificate() == "LEAF-PEM-for-agent-gw-1");
    CHECK(resp.issued_ca_chain() == "CHAIN-PEM");
}

namespace {
// True when the generic store holds a raw row for (agent_id, plugin). Read in SQL,
// NOT through InventoryStore::get: get() excludes typed sources (ADR-0070 D12), so
// a get()-based check would stay green with the gateway skip deleted.
bool generic_row_exists(yuzu::server::pg::PgPool& pool, const std::string& agent_id,
                        const std::string& plugin) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = yuzu::server::pg::exec_params(
        lease.get(),
        "SELECT 1 FROM inventory_store.inventory_data WHERE agent_id = $1 AND plugin = $2",
        std::vector<std::string>{agent_id, plugin});
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return PQntuples(res.get()) > 0;
}

// Pre-migrated template (see PgTestTemplate in test_helpers.hpp): the generic
// InventoryStore is the only PG store these two [pg] tests construct.
yuzu::test::PgTestTemplate inventory_h1_tpl{"agent_svc_inventory", [](const std::string& dsn) {
    yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
    yuzu::server::InventoryStore store{pool};
    if (!store.is_open())
        throw std::runtime_error("agent_svc_inventory template: store failed to migrate");
}};
} // namespace

TEST_CASE("ProxyInventory: device_ci is NOT double-stored into the generic InventoryStore "
          "(H1 — gateway parity + Inventory:Read boundary)",
          "[pg][agent_service][gateway][inventory][device_ci]") {
    // Regression for the round-2 H1: the gateway generic-blob loop must skip every
    // TYPED source (is_typed_inventory_source) — else device_ci's serial/UUID/MAC
    // lands in the generic InventoryStore, whose reads are gated as generic blobs
    // (Inventory:Read) rather than through the typed source's own reader (and breaking
    // direct/gateway parity, since the direct path has no generic loop).
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_h1_tpl);
    // Shared pool: both InventoryStore (schema inventory_store, migrated by the
    // template above) and ResponseStore (schema response_store, migrated by its
    // own constructor below — schemas coexist in one Postgres database) reuse
    // this one connection pool rather than standing up a second ephemeral DB.
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    InventoryStore inv{pool}; // the generic blob store (read on Inventory:Read)
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);

    // Register a gateway session so ProxyInventory resolves the agent_id.
    auto reg = make_gw_register(h.auth_mgr, "agent-gw-inv", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());
    const std::string session_id = rresp.session_id();
    REQUIRE_FALSE(session_id.empty());

    // A report carrying BOTH a typed source (device_ci) and a generic source.
    apb::InventoryReport rpt;
    rpt.set_session_id(session_id);
    (*rpt.mutable_plugin_data())["device_ci"] = "raw-canonical-blob"; // typed → must be skipped
    (*rpt.mutable_plugin_data())["certificate_inventory"] = "raw-cert-blob"; // typed, no seam yet
    (*rpt.mutable_plugin_data())["custom_source"] = "{\"k\":1}";      // generic → must be stored
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());

    CHECK_FALSE(generic_row_exists(pool, "agent-gw-inv", "device_ci")); // H1: not stored
    // ADR-0070 D12 (slice-2 PR 2a-1): certificate_inventory is reserved as typed
    // before its seam exists, so the gateway drops it rather than storing it here.
    CHECK_FALSE(generic_row_exists(pool, "agent-gw-inv", "certificate_inventory"));
    auto custom_row = inv.get("agent-gw-inv", "custom_source", std::nullopt);
    REQUIRE(custom_row.has_value());
    CHECK(custom_row->has_value()); // generic source still works

}

TEST_CASE("ProxyInventory: software_licensing is NOT double-stored into the generic "
          "InventoryStore (typed-registry same-change rule + SoftwareLicensing boundary)",
          "[pg][agent_service][gateway][inventory][software_licensing]") {
    // Clone of the device_ci H1 parity case for the software_licensing typed key
    // (ADR-3018 Decision 5 / roadmap C-9 pattern): the gateway generic-blob loop
    // must skip every TYPED source (is_typed_inventory_source) — else detected-
    // licence rows (incl. `user_ref`, the ADR-3018 D11 pseudonym) land in the
    // generic InventoryStore, which is read on Inventory:Read, bypassing
    // the SoftwareLicensing securable (and breaking direct/gateway parity,
    // since the direct path has no generic loop).
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_h1_tpl);
    // Shared pool: both InventoryStore and ResponseStore reuse this one
    // connection pool (see the H1 device_ci test above for why that's safe).
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    InventoryStore inv{pool}; // the generic blob store (read on Inventory:Read)
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);
    // No SoftwareLicensingStore wired — the skip must hold regardless of the
    // typed store's presence (the registry, not the store hook, is the guard).

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-lic", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());
    const std::string session_id = rresp.session_id();
    REQUIRE_FALSE(session_id.empty());

    // A report carrying BOTH the typed source and a generic source.
    apb::InventoryReport rpt;
    rpt.set_session_id(session_id);
    (*rpt.mutable_plugin_data())["software_licensing"] =
        "lic\x1fSomeProduct\x1fSomeVendor\x1e";                // typed → must be skipped
    (*rpt.mutable_plugin_data())["custom_source"] = "{\"k\":1}"; // generic → must be stored
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());

    CHECK_FALSE(generic_row_exists(pool, "agent-gw-lic", "software_licensing")); // not stored
    auto custom_row = inv.get("agent-gw-lic", "custom_source", std::nullopt);
    REQUIRE(custom_row.has_value());
    CHECK(custom_row->has_value()); // generic source still works
}

namespace {
// Pre-migrated template covering both stores the app_usage composition tests
// below need: the generic InventoryStore (mixed-version parity check) and
// the typed AppUsageStore (Wave 7 PR7.2).
yuzu::test::PgTestTemplate app_usage_composition_tpl{
    "agent_svc_app_usage", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        yuzu::server::InventoryStore inv_store{pool};
        yuzu::server::AppUsageStore usage_store{pool};
        if (!inv_store.is_open() || !usage_store.is_open())
            throw std::runtime_error("agent_svc_app_usage template: a store failed to migrate");
    }};

// One `lu|`-kind app_usage wire blob (records 0x1E-joined, fields 0x1F-joined,
// kind in field 0) carrying a single executable row — mirrors
// app_usage_ingestion.cpp's parse_app_usage_blob contract exactly.
std::string make_app_usage_blob(const std::string& exe_key) {
    // Adjacent string literals ("\x1f" "1000") deliberately split the hex
    // escape from the following digits — \x consumes every following hex
    // digit greedily, so "\x1f1000" would try to parse "1f1000" as one
    // (out-of-range) hex escape.
    return "lu\x1f" + exe_key + "\x1f" "1000" "\x1f" "2000" "\x1f" "5" "\x1f" "600";
}
} // namespace

TEST_CASE("ReportInventory (direct): reaches ingest_app_usage_report and persists rows",
          "[pg][agent_service][app_usage]") {
    using yuzu::server::AppUsageStore;
    YUZU_REQUIRE_PG_DB_TPL(db, app_usage_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);

    AppUsageStore usage{pool};
    REQUIRE(usage.is_open());
    h.svc.set_app_usage_store(&usage);

    auto raw = mint_enrollment_token(h.auth_mgr, "t1", /*max_uses=*/1, std::chrono::hours(1));
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-direct-usage");
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(raw);
    apb::RegisterResponse resp;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &resp).ok());
    REQUIRE(resp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(resp.session_id());
    (*rpt.mutable_content_hashes())["app_usage"] = "claimed-hash";
    (*rpt.mutable_plugin_data())["app_usage"] = make_app_usage_blob("chrome.exe");
    apb::InventoryAck ack;
    REQUIRE(h.svc.ReportInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK(ack.received());
    // A successful full-replace never nacks.
    CHECK(std::find(ack.need_full().begin(), ack.need_full().end(), "app_usage") ==
          ack.need_full().end());

    auto rows = usage.get_agent_last_used("agent-direct-usage");
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].exe_key == "chrome.exe");
}

TEST_CASE("ProxyInventory (gateway): reaches ingest_app_usage_report and persists rows",
          "[pg][agent_service][gateway][app_usage]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::AppUsageStore;
    YUZU_REQUIRE_PG_DB_TPL(db, app_usage_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    AppUsageStore usage{pool};
    REQUIRE(usage.is_open());
    gateway_svc.set_app_usage_store(&usage);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-usage", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    (*rpt.mutable_content_hashes())["app_usage"] = "claimed-hash";
    (*rpt.mutable_plugin_data())["app_usage"] = make_app_usage_blob("notepad.exe");
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK(std::find(ack.need_full().begin(), ack.need_full().end(), "app_usage") ==
          ack.need_full().end());

    auto rows = usage.get_agent_last_used("agent-gw-usage");
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].exe_key == "notepad.exe");
}

TEST_CASE("ProxyInventory: app_usage is NOT double-stored into the generic InventoryStore "
          "(mixed-version parity, adjudication P1)",
          "[pg][agent_service][gateway][inventory][app_usage]") {
    // A gateway-proxied report carrying an app_usage blob must leave the
    // generic InventoryStore with NO app_usage row for that agent — the same
    // H1 parity/leak-prevention shape as the device_ci and software_licensing
    // cases above, extended to the newest typed source.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::AppUsageStore;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, app_usage_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    InventoryStore inv{pool}; // the generic blob store (read on Inventory:Read)
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);
    AppUsageStore usage{pool};
    REQUIRE(usage.is_open());
    gateway_svc.set_app_usage_store(&usage);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-usage-mixed", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    (*rpt.mutable_content_hashes())["app_usage"] = "claimed-hash";
    (*rpt.mutable_plugin_data())["app_usage"] = make_app_usage_blob("firefox.exe"); // typed
    (*rpt.mutable_plugin_data())["custom_source"] = "{\"k\":1}";                    // generic
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());

    // The typed seam WAS reached (the store has the row)...
    auto rows = usage.get_agent_last_used("agent-gw-usage-mixed");
    REQUIRE(rows.has_value());
    CHECK(rows->size() == 1);
    // ...but the generic store never sees it.
    CHECK_FALSE(generic_row_exists(pool, "agent-gw-usage-mixed", "app_usage")); // not stored
    auto custom_row = inv.get("agent-gw-usage-mixed", "custom_source", std::nullopt);
    REQUIRE(custom_row.has_value());
    CHECK(custom_row->has_value()); // generic source still works
}

TEST_CASE("ProxyInventory: a generic entry whose plugin name is over the cursor bound is dropped, "
          "the report's other entries are stored",
          "[pg][agent_service][gateway][inventory]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, app_usage_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-longkey", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    const std::string long_plugin(yuzu::server::kMaxPluginBytes + 1, 'z');
    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    rpt.mutable_collected_at()->set_millis_epoch(-5'000'000); // nonsense clock
    (*rpt.mutable_plugin_data())[long_plugin] = "{\"k\":1}";
    (*rpt.mutable_plugin_data())["custom_source"] = "{\"k\":2}";
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK(ack.received());

    CHECK_FALSE(generic_row_exists(pool, "agent-gw-longkey", long_plugin));
    auto row = inv.get("agent-gw-longkey", "custom_source", std::nullopt);
    REQUIRE(row.has_value());
    REQUIRE(row->has_value());
    CHECK((*row)->collected_at > 0); // the receipt time, not the negative value on the wire
}

namespace {
// Pre-migrated template for the certificate_inventory composition tests (slice-2 PR 2a-2a): the
// generic InventoryStore (the gateway must NOT double-store into it) and the typed store.
yuzu::test::PgTestTemplate cert_inventory_composition_tpl{
    "agent_svc_cert_inventory", [](const std::string& dsn) {
        yuzu::server::pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        yuzu::server::InventoryStore inv_store{pool};
        yuzu::server::CertificateInventoryStore cert_store{pool};
        if (!inv_store.is_open() || !cert_store.is_open())
            throw std::runtime_error(
                "agent_svc_cert_inventory template: a store failed to migrate");
    }};

// A minimal valid `certificate_inventory` blob: one ok store and one certificate in it.
std::string make_cert_inventory_blob() {
    const std::string sha(64, 'a');
    return "ver|1\n"
           "store|LocalMachine\\\\Root|machine|ok||1\n"
           "cert|" + sha + "|" + std::string(40, 'b') + "|" + std::string(64, 'c') +
           "|3|0A1B|CN=x|CN=y|" + std::string(64, 'd') + "|" + std::string(64, 'e') +
           "|2020-01-01T00:00:00Z|2030-01-01T00:00:00Z\n"
           "loc|" + sha + "|LocalMachine\\\\Root|\n";
}

bool cert_inventory_nacked(const apb::InventoryAck& ack) {
    return std::find(ack.need_full().begin(), ack.need_full().end(), "certificate_inventory") !=
           ack.need_full().end();
}
} // namespace

TEST_CASE("ReportInventory (direct): certificate_inventory is stored, then erased by "
          "delete_agent",
          "[pg][agent_service][certinv]") {
    using yuzu::server::CertificateInventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, cert_inventory_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    CertificateInventoryStore certs{pool};
    REQUIRE(certs.is_open());
    h.svc.set_certificate_inventory_store(&certs);

    auto raw = mint_enrollment_token(h.auth_mgr, "t1", /*max_uses=*/1, std::chrono::hours(1));
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-direct-cert");
    req.mutable_info()->set_hostname("host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(raw);
    apb::RegisterResponse resp;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &resp).ok());
    REQUIRE(resp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(resp.session_id());
    (*rpt.mutable_content_hashes())["certificate_inventory"] = "claimed-hash";
    (*rpt.mutable_plugin_data())["certificate_inventory"] = make_cert_inventory_blob();
    apb::InventoryAck ack;
    REQUIRE(h.svc.ReportInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK_FALSE(cert_inventory_nacked(ack));
    REQUIRE(certs.row_counts("agent-direct-cert").has_value());
    CHECK(certs.row_counts("agent-direct-cert")->cert_fact == 1);
    CHECK(certs.row_counts("agent-direct-cert")->cert_location == 1);

    // Erase the device: every certificate row goes.
    REQUIRE(certs.delete_agent("agent-direct-cert"));
    const auto rc = certs.row_counts("agent-direct-cert");
    REQUIRE(rc.has_value());
    CHECK(rc->agent_state + rc->store_state + rc->cert_location + rc->cert_fact + rc->cert_san +
              rc->cert_eku + rc->cert_cdp ==
          0);
}

TEST_CASE("ProxyInventory (gateway): certificate_inventory reaches the typed store, never the "
          "generic one, and delete_agent erases it",
          "[pg][agent_service][gateway][inventory][certinv]") {
    using yuzu::server::CertificateInventoryStore;
    using yuzu::server::InventoryStore;
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, cert_inventory_composition_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);
    CertificateInventoryStore certs{pool};
    REQUIRE(certs.is_open());
    gateway_svc.set_certificate_inventory_store(&certs);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-cert", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    (*rpt.mutable_content_hashes())["certificate_inventory"] = "claimed-hash";
    (*rpt.mutable_plugin_data())["certificate_inventory"] = make_cert_inventory_blob(); // typed
    (*rpt.mutable_plugin_data())["custom_source"] = "{\"k\":1}";                      // generic
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK_FALSE(cert_inventory_nacked(ack));

    REQUIRE(certs.row_counts("agent-gw-cert").has_value());
    CHECK(certs.row_counts("agent-gw-cert")->cert_fact == 1);
    CHECK_FALSE(generic_row_exists(pool, "agent-gw-cert", "certificate_inventory"));
    auto custom_row = inv.get("agent-gw-cert", "custom_source", std::nullopt);
    REQUIRE(custom_row.has_value());
    CHECK(custom_row->has_value()); // generic sources still work

    REQUIRE(certs.delete_agent("agent-gw-cert"));
    const auto rc = certs.row_counts("agent-gw-cert");
    REQUIRE(rc.has_value());
    CHECK(rc->agent_state + rc->store_state + rc->cert_location + rc->cert_fact + rc->cert_san +
              rc->cert_eku + rc->cert_cdp ==
          0);
    CHECK_FALSE(generic_row_exists(pool, "agent-gw-cert", "certificate_inventory"));
}

TEST_CASE("ProxyInventory: over-cap source maps are rejected before generic writes",
          "[pg][agent_service][gateway][inventory][security]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_h1_tpl);
    // Shared pool: both InventoryStore and ResponseStore reuse this one
    // connection pool (see the H1 device_ci test above for why that's safe).
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-source-cap", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    for (int i = 0; i < 65; ++i)
        (*rpt.mutable_plugin_data())["custom-" + std::to_string(i)] = "{}";
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK(ack.received());

    auto rows = inv.get_agent_inventory("agent-gw-source-cap", std::nullopt);
    REQUIRE(rows.has_value());
    CHECK(rows->empty());
    CHECK(h.metrics
              .counter("yuzu_inventory_ingest_total",
                       {{"source", "__report__"}, {"outcome", "rejected"}})
              .value() == 1.0);
}

TEST_CASE("ProxyInventory: a per-source blob nesting past kMcpMaxJsonDepth is rejected, a "
          "healthy sibling source in the same report still stores (#2437-class write-side guard)",
          "[pg][agent_service][gateway][inventory][security]") {
    // Regression for the #2437-class generic InventoryStore write-side guard:
    // ProxyInventory's generic per-source loop is the ONLY call site of
    // InventoryStore::upsert in the tree, and each blob is raw wire bytes off
    // an agent with no prior validation. A blob nesting past kMcpMaxJsonDepth
    // must be rejected (skipped) BEFORE it ever reaches upsert - dump() on a
    // too-deep stored value is unboundedly recursive and would SIGSEGV the
    // whole process on a later read. A poisoned source must not affect any
    // OTHER healthy source in the same report.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_h1_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-depth", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    // Reachability-proxy depth (35 > kMcpMaxJsonDepth's 32) - never the real
    // ~100,000-level attack depth in a test.
    const std::string poisoned = std::string(35, '[') + std::string(35, ']');

    apb::InventoryReport rpt;
    rpt.set_session_id(rresp.session_id());
    (*rpt.mutable_plugin_data())["poisoned_source"] = poisoned;
    (*rpt.mutable_plugin_data())["healthy_source"] = R"({"k":1})";
    apb::InventoryAck ack;
    REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    CHECK(ack.received()); // overall report still acked

    auto poisoned_row = inv.get("agent-gw-depth", "poisoned_source", std::nullopt);
    REQUIRE(poisoned_row.has_value()); // not degraded
    CHECK_FALSE(poisoned_row->has_value()); // rejected, never stored

    auto healthy_row = inv.get("agent-gw-depth", "healthy_source", std::nullopt);
    REQUIRE(healthy_row.has_value());
    REQUIRE(healthy_row->has_value());
    CHECK((*healthy_row)->data_json == R"({"k":1})"); // healthy sibling stored correctly

    // Fixed sentinel, never the raw plugin_name: that name is caller-supplied
    // for the generic source family, so labeling on it would let one agent
    // mint unbounded metric series (see the next TEST_CASE). outcome is its
    // OWN "rejected_depth" value, distinct from the whole-report-cap
    // "rejected" outcome (inventory_ingestion.cpp), so this per-blob
    // rejection does not page the YuzuInventoryReportRejected alert's
    // source-map-cap runbook.
    CHECK(h.metrics
              .counter("yuzu_inventory_ingest_total",
                       {{"source", "__generic__"}, {"outcome", "rejected_depth"}})
              .value() == 1.0);
    // Adversarial-review finding: a per-blob depth rejection must NOT also
    // increment the whole-report-cap outcome, or the YuzuInventoryReportRejected
    // alert (which sums ALL outcome="rejected" series) fires with the wrong
    // runbook for a single over-depth blob that never came close to the
    // report's 64-source cap.
    CHECK(h.metrics
              .counter("yuzu_inventory_ingest_total",
                       {{"source", "__generic__"}, {"outcome", "rejected"}})
              .value() == 0.0);
}

TEST_CASE("ProxyInventory: rejecting over-depth blobs under many distinct caller-chosen source "
          "names stays on ONE bounded metric series, not one per name (#2437-class cardinality)",
          "[pg][agent_service][gateway][inventory][security]") {
    // Gate 8 fix: an earlier version of the write-side guard used the raw,
    // agent-supplied plugin_name as the metric label - an authenticated agent
    // could mint an unbounded number of retained series just by resubmitting
    // an over-depth blob under a different made-up source name each time.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    using yuzu::server::InventoryStore;
    YUZU_REQUIRE_PG_DB_TPL(db, inventory_h1_tpl);
    yuzu::server::pg::PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    REQUIRE(pool.valid());
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    InventoryStore inv{pool};
    REQUIRE(inv.is_open());
    gateway_svc.set_inventory_store(&inv);

    auto reg = make_gw_register(h.auth_mgr, "agent-gw-depth-2", /*csr_pem=*/"");
    apb::RegisterResponse rresp;
    REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &reg, &rresp).ok());
    REQUIRE(rresp.accepted());

    const std::string poisoned = std::string(35, '[') + std::string(35, ']');
    for (int i = 0; i < 5; ++i) {
        apb::InventoryReport rpt;
        rpt.set_session_id(rresp.session_id());
        (*rpt.mutable_plugin_data())["source_" + std::to_string(i)] = poisoned;
        apb::InventoryAck ack;
        REQUIRE(gateway_svc.ProxyInventory(/*context=*/nullptr, &rpt, &ack).ok());
    }

    // Five distinct source names, all rejected: if the fix still labeled on
    // the raw name, each would land in its own series and this would read 1,
    // not 5. Reading 5 is only possible if all five collapsed onto the SAME
    // bounded sentinel series.
    CHECK(h.metrics
              .counter("yuzu_inventory_ingest_total",
                       {{"source", "__generic__"}, {"outcome", "rejected_depth"}})
              .value() == 5.0);
}

TEST_CASE("ProxyRegister: no signer wired → enrolls but issues no cert (graceful degrade)",
          "[pg][agent_service][register][gateway][pki][pr5d]") {
    // The pre-PR5d behavior, now the explicit fallback: a CSR with no signer
    // (CA inactive) must still enroll the agent, just without a cert.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    auto req = make_gw_register(h.auth_mgr, "agent-gw-2", "FAKE-CSR");
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(resp.accepted());
    CHECK(resp.issued_certificate().empty());
    CHECK(resp.issued_ca_chain().empty());
}

TEST_CASE("ProxyRegister: signer wired but no CSR → signer not called, no cert",
          "[pg][agent_service][register][gateway][pki][pr5d]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    int calls = 0;
    gateway_svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
            -> std::optional<std::pair<std::string, std::string>> {
            ++calls;
            return std::make_pair("X", "Y");
        });

    auto req = make_gw_register(h.auth_mgr, "agent-gw-3", /*csr_pem=*/"");
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(resp.accepted());
    CHECK(calls == 0); // no CSR → signer never invoked
    CHECK(resp.issued_certificate().empty());
}

TEST_CASE("ProxyRegister: signing failure is non-fatal (agent still enrolled)",
          "[pg][agent_service][register][gateway][pki][pr5d]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};

    gateway_svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
            -> std::optional<std::pair<std::string, std::string>> { return std::nullopt; });

    auto req = make_gw_register(h.auth_mgr, "agent-gw-4", "FAKE-CSR");
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(resp.accepted()); // enrollment succeeds even though signing failed
    CHECK(resp.enrollment_status() == "enrolled");
    CHECK(resp.issued_certificate().empty());
}

TEST_CASE("Register (direct): a wired signer issues a per-agent cert — parity with ProxyRegister",
          "[pg][agent_service][register][pki][pr5d]") {
    // Locks the direct-path issuance block (agent_service_impl.cpp:539) that
    // ProxyRegister mirrors. Without this, a future edit to the direct block
    // would silently break the parity PR5d depends on (consistency Gate-4 SHOULD).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    int calls = 0;
    std::string seen_csr, seen_id;
    auto seen_src = yuzu::server::CertIssuanceSource::GatewayProxy; // sentinel ≠ expected
    h.svc.set_agent_cert_signer(
        [&](const std::string& csr, const std::string& id,
            yuzu::server::CertIssuanceSource src)
            -> std::optional<std::pair<std::string, std::string>> {
            ++calls;
            seen_csr = csr;
            seen_id = id;
            seen_src = src;
            return std::make_pair("LEAF-PEM-for-" + id, "CHAIN-PEM");
        });

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-direct-1");
    req.mutable_info()->set_hostname("h");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(mint_enrollment_token(h.auth_mgr, "test", 0, std::chrono::hours(1)));
    req.set_csr_pem("FAKE-CSR");

    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(resp.accepted());
    CHECK(calls == 1);
    CHECK(seen_csr == "FAKE-CSR");
    CHECK(seen_id == "agent-direct-1");
    // #1290: the direct path tags issuance `direct` (vs the gateway's gateway_proxy).
    CHECK(seen_src == yuzu::server::CertIssuanceSource::Direct);
    CHECK(resp.issued_certificate() == "LEAF-PEM-for-agent-direct-1");
    CHECK(resp.issued_ca_chain() == "CHAIN-PEM");
}

TEST_CASE("ProxyRegister: the signer is called with the RELAYED agent_id, never the CSR subject "
          "(confused-deputy identity-binding defense, #1273 B-2)",
          "[pg][agent_service][register][gateway][pki][pr5d][security]") {
    // The confused-deputy defense: identity is set from the authenticated
    // enrollment (`info.agent_id()`), NOT from anything in the attacker-relayed
    // CSR. A CSR whose bytes "claim" a different agent must still cause the signer
    // to be called with the registering agent_id — so the issued leaf binds to the
    // enrolled id, not the CSR's. (X509_REQ_verify proves key-ownership only; this
    // pins that the service layer ignores CSR-asserted identity.)
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    std::string seen_id;
    gateway_svc.set_agent_cert_signer(
        [&](const std::string&, const std::string& id, yuzu::server::CertIssuanceSource)
            -> std::optional<std::pair<std::string, std::string>> {
            seen_id = id;
            return std::make_pair("LEAF-for-" + id, "CHAIN");
        });

    // CSR blob "claims" victim-agent; the enrollment is for attacker-agent.
    auto req = make_gw_register(h.auth_mgr, "attacker-agent",
                                "CSR-with-subject-CN=victim-agent");
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK(seen_id == "attacker-agent");                         // relayed id, NOT the CSR's
    CHECK(resp.issued_certificate() == "LEAF-for-attacker-agent");
    CHECK(resp.issued_certificate().find("victim") == std::string::npos);
}

TEST_CASE("ProxyRegister: a THROWING signer cannot crash the gateway handler (#1273 B-2)",
          "[pg][agent_service][register][gateway][pki][pr5d][security]") {
    // The signer runs inside the sync gRPC handler; an exception out of it would
    // otherwise propagate and `terminate` the now-gateway-reachable service. The
    // shared signer is wrapped in try/catch — this pins that a throwing signer
    // degrades to "enrolled, no cert" rather than taking the process down.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    gateway_svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
            -> std::optional<std::pair<std::string, std::string>> {
            throw std::runtime_error("signer blew up (key load glitch / OpenSSL error)");
        });

    auto req = make_gw_register(h.auth_mgr, "agent-gw-throw", "FAKE-CSR");
    apb::RegisterResponse resp;
    grpc::Status status;
    REQUIRE_NOTHROW(status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp));
    REQUIRE(status.ok());
    CHECK(resp.accepted());                       // enrollment still succeeds
    CHECK(resp.issued_certificate().empty());     // no cert, no crash
}

TEST_CASE("Register (direct): a THROWING signer cannot crash the handler either "
          "(parity with ProxyRegister, #1273 B-2)",
          "[pg][agent_service][register][pki][pr5d][security]") {
    // Parity: the direct Register path shares the same try/catch crash-safety as
    // ProxyRegister (both signer sites are now exception-contained).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    h.svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
            -> std::optional<std::pair<std::string, std::string>> {
            throw std::runtime_error("signer blew up");
        });
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-direct-throw");
    req.mutable_info()->set_hostname("h");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(mint_enrollment_token(h.auth_mgr, "test", 0, std::chrono::hours(1)));
    req.set_csr_pem("FAKE-CSR");

    apb::RegisterResponse resp;
    grpc::Status status;
    REQUIRE_NOTHROW(status = h.svc.Register(/*context=*/nullptr, &req, &resp));
    REQUIRE(status.ok());
    CHECK(resp.accepted());
    CHECK(resp.issued_certificate().empty());
}

TEST_CASE("notify_exec_tracker: RUNNING maps to status='running' with "
          "completed_at=0",
          "[pg][agent_service][executions][issue872]") {
    // RUNNING is the only non-terminal mapping in the switch — it stamps
    // first_response_at but leaves completed_at zero. A regression that
    // unifies the RUNNING and terminal branches (treating RUNNING as
    // completed) would flip executions to "done" on their first chunk.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-A", "echo", "", exec_id);

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::RUNNING,
                                                      /*output=*/"row-1");
    h.svc.process_gateway_response("agent-1", resp);

    auto statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].agent_id == "agent-1");
    CHECK(statuses[0].status == "running");
    CHECK(statuses[0].first_response_at > 0);
    CHECK(statuses[0].completed_at == 0);
}

TEST_CASE("process_gateway_response: the __keepalive__ sentinel renews the concurrency claim "
          "without storing a response row or tagging an SSE output line (CHAOS-TTL-1)",
          "[pg][agent_service][executions][concurrency][adr1007]") {
    // The agent's concurrency-claim keepalive thread (agents/core/src/agent.cpp)
    // sends a bare RUNNING with this exact output sentinel on a fixed interval,
    // independent of any real plugin progress — see the twin intercept in
    // process_agent_response (agent_service_impl.cpp's direct-Subscribe RUNNING
    // branch) and this function's own. It must reach notify_exec_tracker (so
    // ExecutionTracker::renew_concurrency_claim fires) but must NOT be treated
    // as a real output row.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-keepalive", "echo", "", exec_id);

    auto ping = GatewayResponseHarness::make_response("cmd-keepalive", apb::CommandResponse::RUNNING,
                                                       /*output=*/"__keepalive__");
    h.svc.process_gateway_response("agent-1", ping);

    // Reached notify_exec_tracker: the agent_exec_status row was touched
    // exactly as a real 'running' CommandResponse would (same assertion shape
    // as the RUNNING test just above).
    auto ka_statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(ka_statuses.size() == 1);
    CHECK(ka_statuses[0].status == "running");
    CHECK(ka_statuses[0].first_response_at > 0);
    CHECK(ka_statuses[0].completed_at == 0);

    // Did NOT reach ResponseStore::store — no row landed for the drawer/SSE.
    auto rows_opt = h.responses.query_by_execution(exec_id, kAllRows);
    REQUIRE(rows_opt.has_value());
    CHECK(rows_opt->empty());
}

TEST_CASE("notify_exec_tracker: the by-command concurrency-claim fallback fires end-to-end "
          "through process_gateway_response when execution_id cannot be resolved (cpp-safety "
          "Gate 8 reconciliation-review finding, PR #3784)",
          "[pg][agent_service][executions][concurrency][adr1007]") {
    // The ExecutionTracker-level test ("release_concurrency_claim_by_command /
    // renew_concurrency_claim_by_command restore claim release/renewal...",
    // test_execution_tracker.cpp) proves the fallback methods work in
    // isolation. It does NOT prove notify_exec_tracker's own decision logic
    // (the RUNNING-vs-terminal switch, the unrecorded-execution-id branch
    // condition) actually reaches them correctly when driven through the
    // real AgentServiceImpl entry point a live agent connection uses. This
    // test closes that gap: deliberately never calls record_command_dispatch
    // (so the provenance lookup genuinely misses, matching an unresolved
    // workflow-step dispatch or a correlation-table degrade), claims a slot
    // directly on the tracker, then drives real CommandResponses through
    // process_gateway_response and asserts the claim renews then releases.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    const int64_t now0 = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
    auto claimed = ts.tracker->claim_concurrency_slots(
        "def-fallback-e2e", "exec-unresolved", "cmd-fallback-e2e", {"agent-1"},
        /*expires_at=*/now0 + 2);
    REQUIRE(claimed.size() == 1);

    // A RUNNING response with no recorded execution_id mapping must renew
    // the claim via renew_concurrency_claim_by_command, not silently drop
    // it — proven by advancing past the SHORT original expiry and checking
    // the reconciler does NOT force-release it.
    auto running = GatewayResponseHarness::make_response(
        "cmd-fallback-e2e", apb::CommandResponse::RUNNING, /*output=*/"row-1");
    h.svc.process_gateway_response("agent-1", running);

    REQUIRE(ts.tracker->reconcile_stale_concurrency_claims(now0) == 0); // prime the anchor
    CHECK(ts.tracker->reconcile_stale_concurrency_claims(now0 + 5) == 0); // past ORIGINAL expiry
    CHECK(ts.tracker
              ->claim_concurrency_slots("def-fallback-e2e", "exec-other", "cmd-probe-1",
                                        {"agent-1"}, now0 + 100)
              .empty()); // still held — the RUNNING response renewed it

    // A terminal response with no recorded execution_id mapping must
    // release the claim via release_concurrency_claim_by_command.
    auto done = GatewayResponseHarness::make_response("cmd-fallback-e2e",
                                                       apb::CommandResponse::SUCCESS,
                                                       /*output=*/"", /*exit_code=*/0);
    h.svc.process_gateway_response("agent-1", done);

    CHECK(ts.tracker
              ->claim_concurrency_slots("def-fallback-e2e", "exec-other-2", "cmd-probe-2",
                                        {"agent-1"}, now0 + 100)
              .size() == 1); // released — a fresh claim succeeds

    // Confirms nothing leaked into the normal execution_id-resolved path
    // (no agent_exec_status row, since no execution was ever created/
    // correlated for this command_id).
    CHECK(h.responses.query_by_execution("exec-unresolved", kAllRows)->empty());
}

TEST_CASE("notify_exec_tracker: a __guard__- command_id short-circuits the by-command fallback "
          "before either renew or release fires (Fable adversarial-review finding, PR #3784)",
          "[pg][agent_service][executions][concurrency][adr1007]") {
    // __guard__.* dispatches are system-caller, definition-less, and can
    // never carry a per-device concurrency claim — the skip exists purely
    // to avoid a wasted write-pool lease on every guard push/reconcile
    // response. Prove it actually short-circuits: a claim taken under a
    // DIFFERENT, real command_id must survive a __guard__-prefixed
    // response arriving with no recorded execution_id mapping.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    auto claimed = ts.tracker->claim_concurrency_slots("def-guard-skip", "exec-unresolved-2",
                                                        "cmd-real-command", {"agent-1"},
                                                        /*expires_at=*/9999999999);
    REQUIRE(claimed.size() == 1);

    auto guard_ping = GatewayResponseHarness::make_response(
        "__guard__-reconcile-1-abc123", apb::CommandResponse::RUNNING, /*output=*/"");
    h.svc.process_gateway_response("agent-1", guard_ping);
    auto guard_terminal = GatewayResponseHarness::make_response(
        "__guard__-reconcile-1-abc123", apb::CommandResponse::SUCCESS, /*output=*/"");
    h.svc.process_gateway_response("agent-1", guard_terminal);

    // The unrelated real claim must be completely untouched by either
    // __guard__- response.
    CHECK(ts.tracker
              ->claim_concurrency_slots("def-guard-skip", "exec-other", "cmd-probe",
                                        {"agent-1"}, 9999999999)
              .empty());
}

TEST_CASE("notify_exec_tracker: SUCCESS maps to status='success' and stamps "
          "completed_at",
          "[pg][agent_service][executions][issue872]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-A", "echo", "", exec_id);

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::SUCCESS,
                                                      /*output=*/"", /*exit_code=*/0);
    h.svc.process_gateway_response("agent-1", resp);

    auto statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "success");
    CHECK(statuses[0].exit_code == 0);
    CHECK(statuses[0].first_response_at > 0);
    CHECK(statuses[0].completed_at > 0);
}

TEST_CASE("notify_exec_tracker: FAILURE preserves error_detail and exit_code",
          "[pg][agent_service][executions][issue872]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-A", "echo", "", exec_id);

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::FAILURE,
                                                      /*output=*/"", /*exit_code=*/3);
    resp.mutable_error()->set_message("plugin returned non-zero");
    h.svc.process_gateway_response("agent-1", resp);

    auto statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].status == "failure");
    CHECK(statuses[0].exit_code == 3);
    CHECK(statuses[0].error_detail == "plugin returned non-zero");
    CHECK(statuses[0].completed_at > 0);
}

TEST_CASE("notify_exec_tracker: TIMEOUT maps to status='timeout'",
          "[pg][agent_service][executions][issue872]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-A", "echo", "", exec_id);

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::TIMEOUT);
    h.svc.process_gateway_response("agent-1", resp);

    auto statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].agent_id == "agent-1");
    CHECK(statuses[0].status == "timeout");
    CHECK(statuses[0].first_response_at > 0);
    CHECK(statuses[0].completed_at > 0);
    // notify_exec_tracker only populates s.error_detail when resp.has_error().
    // The TIMEOUT response was constructed with no error message, so the
    // resulting column must be empty — pins the has_error()==false arm of
    // the conditional at agent_service_impl.cpp:1157 against a regression
    // that copies the field unconditionally.
    CHECK(statuses[0].error_detail.empty());
}

TEST_CASE("notify_exec_tracker: REJECTED maps to status='rejected'",
          "[pg][agent_service][executions][issue872]") {
    // notify_exec_tracker sets s.first_response_at=0 for REJECTED (the agent
    // rejected the command at dispatch, never began executing — "first
    // response" is conceptually undefined). The DB column still ends up
    // stamped to `now` because the bind layer substitutes
    // `s.first_response_at > 0 ? s.first_response_at : now`
    // (execution_tracker.cpp:363), making the struct-field zero invisible
    // to consumers.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    h.svc.record_command_dispatch("cmd-A", "echo", "", exec_id);

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::REJECTED);
    h.svc.process_gateway_response("agent-1", resp);

    auto statuses = ts.tracker->get_agent_statuses(exec_id);
    REQUIRE(statuses.size() == 1);
    CHECK(statuses[0].agent_id == "agent-1");
    CHECK(statuses[0].status == "rejected");
    CHECK(statuses[0].completed_at > 0);
    // Both first_response_at and completed_at derive from the same
    // `system_clock::now()` snapshot inside update_agent_status — first_response_at
    // via the bind-layer substitution, completed_at via the direct bind. They
    // are written from the same instant, so they cannot legitimately diverge
    // by more than ~1 second. A regression that stops substituting `now` for
    // a zero first_response_at would land first_response_at=0 vs
    // completed_at>1e9, blowing this bound — catches the specific drift the
    // bind-layer comment above warns about, without mocking the clock.
    CHECK(statuses[0].first_response_at >= statuses[0].completed_at - 1);
    CHECK(statuses[0].first_response_at <= statuses[0].completed_at + 1);
}

TEST_CASE("notify_exec_tracker: unmapped command_id is a no-op",
          "[pg][agent_service][executions][issue872]") {
    // Out-of-band dispatch (CLI / direct gRPC) never calls record_command_dispatch.
    // notify_exec_tracker must early-return on empty execution_id rather than
    // upserting under a fabricated id — those rows would be invisible to every
    // tracker query (all filter by execution_id) but would still bloat the
    // table and break the documented "out-of-band = no tracker side effect"
    // contract referenced in agent_service_impl.cpp:1146.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};
    auto exec_id = ts.make_exec();
    // Deliberately do NOT call record_command_dispatch — cmd-orphan is unmapped.

    auto resp = GatewayResponseHarness::make_response("cmd-orphan", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", resp);

    CHECK(ts.tracker->get_agent_statuses(exec_id).empty());
}

TEST_CASE("notify_exec_tracker: non-tracked correlation-id prefixes produce "
          "no tracker row (adversarial review, PR #3780)",
          "[pg][agent_service][executions][issue872]") {
    // The four non-tracked correlation-id prefixes (polchk-/bundle-/
    // preflight-/deployment-) are minted as the execution_id VALUE by
    // PolicyEvaluator/BundleOrchestrator/PreflightRunner/the deployment
    // engine, then explicitly skipped by notify_exec_tracker's
    // starts_with(...) guards (agent_service_impl.cpp) so they never
    // create a phantom agent_exec_status row or publish a phantom
    // agent-transition SSE event. test_execution_tracker.cpp proves the
    // STORE round-trips these values opaquely; THIS test proves the
    // actual DECISION SITE (notify_exec_tracker, reached only through
    // resolve_response_provenance -> ExecutionTracker::lookup_command_record, the
    // PG-backed path this PR migrated) still honours the skip — the
    // property a prior version of this PR's own test claimed to prove
    // but didn't (it looked up an unwritten key, never exercising this
    // decision site at all).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    for (const std::string execution_id :
         {"polchk-abc123", "bundle-def456", "preflight-run1-check2", "deployment-xyz-stage"}) {
        CAPTURE(execution_id);
        const std::string command_id = "plugin-cmd-" + execution_id;
        h.svc.record_command_dispatch(command_id, "echo", "", execution_id);

        auto resp = GatewayResponseHarness::make_response(command_id, apb::CommandResponse::SUCCESS);
        h.svc.process_gateway_response("agent-1", resp);

        CHECK(ts.tracker->get_agent_statuses(execution_id).empty());
    }
}

TEST_CASE("resolve_response_provenance bumps yuzu_exec_correlation_read_degrade_total "
          "by reason (adversarial review, PR #3780)",
          "[pg][agent_service][executions]") {
    // The read-degrade counter is the only signal for a sustained lookup
    // failure on this hot path (hit on every CommandResponse) — mirrors
    // test_software_inventory_store.cpp's "read-degrade bumps
    // yuzu_inventory_read_degrade_total by reason (#1675)" precedent.
    // Dropping the command_execution table under the open store forces a
    // genuine query_failed on the next lookup (not a coincidental
    // pool-exhaustion path).
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    TrackerScope ts{h.svc, pool};

    h.svc.record_command_dispatch("cmd-A", "echo", "", "exec-42"); // a mapping DOES exist...

    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        auto drop = pg::exec_params(lease.get(),
                                    "DROP TABLE execution_tracker.command_execution",
                                    std::vector<std::string>{});
        REQUIRE(drop.status() == PGRES_COMMAND_OK);
    }

    // ...but the lookup can no longer reach it.
    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::SUCCESS);
    h.svc.process_gateway_response("agent-1", resp);

    // A frame's provenance is resolved ONCE (#4990), with one bounded retry on a degraded read:
    // both attempts hit the dropped table, so the counter increments twice per response, and the
    // frame is counted as lookup_degraded and stored as unverified, never as ordinary.
    CHECK(h.metrics
              .counter("yuzu_exec_correlation_read_degrade_total", {{"reason", "query_failed"}})
              .value() == 2.0);
    CHECK(h.metrics
              .counter("yuzu_server_response_provenance_total", {{"outcome", "lookup_degraded"}})
              .value() == 1.0);
    auto rows = h.responses.get_by_instruction("cmd-A", kAllRows);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    CHECK((*rows)[0].plugin == std::string(yuzu::server::kUnverifiedProvenanceLabel));
}

TEST_CASE("notify_exec_tracker: null tracker pointer is a no-op (shutdown contract)",
          "[pg][agent_service][executions][issue872]") {
    // The atomic-load-acquire in notify_exec_tracker is the read half of the
    // shutdown contract — ServerImpl drains gRPC, calls
    // set_execution_tracker(nullptr) with release ordering, then resets the
    // owning unique_ptr. A refactor that drops the null guard (e.g. assumes
    // tracker stays non-null once set) would crash in the shutdown window.
    // Pinned explicitly via the set→unset path, not just the never-set path
    // every other GatewayResponseHarness test exercises implicitly.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    {
        TrackerScope ts{h.svc, pool};
        // ~TrackerScope calls set_execution_tracker(nullptr) before destroying
        // the tracker, leaving svc.execution_tracker_ at nullptr.
    }
    h.svc.record_command_dispatch("cmd-A", "echo", "", "exec-42");

    auto resp = GatewayResponseHarness::make_response("cmd-A", apb::CommandResponse::SUCCESS);
    // Must not crash, must not dereference the destroyed tracker.
    h.svc.process_gateway_response("agent-1", resp);
}

// ── #1067 — admin-denied agent must NOT consume an enrollment token ─────────

TEST_CASE("Register: admin-denied agent does not consume the enrollment token (#1067)",
          "[pg][agent_service][register][enrollment][issue1067]") {
    // W1.4 UP-M3: the consume happened BEFORE the admin-deny check, so a denied
    // attacker burned a use of the token on every attempt — depleting a
    // max_uses=1 token until the legitimate agent could no longer enroll. The
    // early PendingStatus::denied check pre-empts the consume.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    auto raw =
        mint_enrollment_token(h.auth_mgr, "dos-test", /*max_uses=*/1, std::chrono::hours(1));

    // Mark the attacker's agent_id admin-denied.
    REQUIRE(h.auth_mgr.add_pending_agent("denied-agent", "evil-host", "linux", "x86_64", "0.0.0-test")
                .has_value());
    REQUIRE(h.auth_mgr.deny_pending_agent("denied-agent", "admin").value() == PendingTransitionOutcome::changed);
    REQUIRE(h.auth_mgr.get_pending_status("denied-agent").value() ==
            yuzu::server::auth::PendingStatus::denied);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("denied-agent");
    req.mutable_info()->set_hostname("evil-host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(raw);

    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK_FALSE(resp.accepted());
    CHECK(resp.enrollment_status() == "denied");
    // Not the token refusal text: an agent that read this token from a file removes the
    // file only on that exact text, and the token here was valid.
    CHECK(resp.reject_reason() == "enrollment denied by administrator");
    // gov #1134: the denied rejection emits the bounded SIEM-routed counter.
    CHECK(h.metrics
              .counter("yuzu_register_denied_total",
                       {{"source", "direct"}, {"event", "security"}})
              .value() == 1.0);

    // Core invariant: the denied attempt did NOT consume the token.
    auto tokens = h.auth_mgr.list_enrollment_tokens().value();
    REQUIRE(tokens.size() == 1);
    CHECK(tokens[0].use_count == 0);

    // And the single use is still available to a legitimate agent — proving the
    // max_uses=1 token was not depleted by the denied attacker.
    auto claim = h.auth_mgr.consume_and_enroll(raw, "good-agent", "good-host", "linux", "x86_64", "0.0.0-test");
    REQUIRE(claim.has_value());
    CHECK(claim->kind == yuzu::server::auth::ConsumeEnrollResult::Kind::enrolled);
}

// ── #1065 — success-path enrollment audit is emitted (was fire-and-forget) ──

TEST_CASE("Register: successful token enrollment emits a success audit row (#1065)",
          "[pg][agent_service][register][enrollment][audit][issue1065]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    auto raw =
        mint_enrollment_token(h.auth_mgr, "ok-test", /*max_uses=*/1, std::chrono::hours(1));

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("enroll-ok");
    req.mutable_info()->set_hostname("good-host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.mutable_info()->set_agent_version("0.0.0-test");
    req.set_enrollment_token(raw);

    apb::RegisterResponse resp;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &resp).ok());
    CHECK(resp.accepted());

    // The success-path audit row is now captured + persisted (#1065). Find it
    // by its stable fields rather than the action constant.
    auto rows = h.audit->query({});
    REQUIRE(rows.has_value());
    bool found = false;
    for (const auto& ev : *rows) {
        if (ev.action == "enrollment.token_consumed" && ev.result == "success" &&
            ev.principal == "agent:enroll-ok" && ev.target_type == "enrollment_token") {
            found = true;
            break;
        }
    }
    CHECK(found);
}

TEST_CASE("ProxyRegister: admin-denied agent does not consume the enrollment token (#1067)",
          "[pg][agent_service][register][enrollment][gateway][issue1067]") {
    // Sibling of the direct-Register #1067 test. The gateway ProxyRegister path
    // proxies the agent's RegisterRequest unmodified and had the same
    // consume-before-deny ordering — so the token-depletion DoS was equally
    // reachable here until the early PendingStatus::denied check was mirrored.
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    gateway_svc.set_audit_store(h.audit.get());
    auto raw =
        mint_enrollment_token(h.auth_mgr, "gw-dos-test", /*max_uses=*/1, std::chrono::hours(1));
    REQUIRE(h.auth_mgr.add_pending_agent("gw-denied", "evil-host", "linux", "x86_64", "0.0.0-test")
                .has_value());
    REQUIRE(h.auth_mgr.deny_pending_agent("gw-denied", "admin").value() == PendingTransitionOutcome::changed);

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("gw-denied");
    req.mutable_info()->set_hostname("evil-host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token(raw);

    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);

    REQUIRE(status.ok());
    CHECK_FALSE(resp.accepted());
    CHECK(resp.enrollment_status() == "denied");
    CHECK(resp.reject_reason() == "enrollment denied by administrator");
    CHECK(h.metrics
              .counter("yuzu_register_denied_total",
                       {{"source", "gateway_proxy"}, {"event", "security"}})
              .value() == 1.0);
    auto tokens = h.auth_mgr.list_enrollment_tokens().value();
    REQUIRE(tokens.size() == 1);
    CHECK(tokens[0].use_count == 0); // token not depleted via the gateway path

    // The single use is still available — proving non-depletion via the gateway
    // path too (symmetry with the direct-Register #1067 test).
    auto gw_claim = h.auth_mgr.consume_and_enroll(raw, "good-gw-agent", "good-host", "linux", "x86_64", "0.0.0-test");
    REQUIRE(gw_claim.has_value());
    CHECK(gw_claim->kind == yuzu::server::auth::ConsumeEnrollResult::Kind::enrolled);
}

// ── #1064 — ProxyRegister origin-IP attribution ─────────────────────────────

TEST_CASE("ProxyRegister: audit attributes the agent origin IP, not the gateway IP (#1064)",
          "[pg][agent_service][register][enrollment][gateway][issue1064]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    gateway_svc.set_audit_store(h.audit.get());

    // An INVALID enrollment token drives the denied/failure audit site — where
    // the #1064 attribution records source_ip=agent origin + gateway_ip in
    // detail. context is nullptr (as in every ProxyRegister test) so the gateway
    // transport IP is empty; the attribution then comes ENTIRELY from
    // gateway_observed_peer, making the agent-vs-gateway distinction observable.
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("gw-origin-test");
    req.mutable_info()->set_hostname("agent-host");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.set_enrollment_token("no-such-token-xyz");
    apb::RegisterResponse resp;

    auto failure_row = [&]() -> yuzu::server::AuditEvent {
        auto rows = h.audit->query({});
        REQUIRE(rows.has_value());
        for (const auto& ev : *rows) {
            if (ev.result == "failure")
                return ev;
        }
        return {};
    };

    SECTION("origin observed → source_ip is the agent IP, not the gateway") {
        req.set_gateway_observed_peer("203.0.113.7");
        REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp).ok());
        CHECK_FALSE(resp.accepted());
        const auto row = failure_row();
        CHECK(row.source_ip == "203.0.113.7"); // agent origin — the core attribution proof
        // gateway_ip key is always recorded; its VALUE is empty here only
        // because the test passes context=nullptr (no transport peer). With a
        // real context it would carry the gateway's IP. source_ip above is the
        // assertion that proves agent-origin vs gateway attribution.
        CHECK(row.detail.find("gateway_ip=") != std::string::npos);
        CHECK(row.detail.find("origin_observed=false") == std::string::npos);
    }

    SECTION("origin absent → falls back to gateway IP, flagged origin_observed=false") {
        // No gateway_observed_peer set; null context → gateway IP empty.
        REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp).ok());
        const auto row = failure_row();
        CHECK(row.source_ip.empty()); // gateway-IP fallback (empty under null ctx)
        CHECK(row.detail.find("origin_observed=false") != std::string::npos);
    }

    SECTION("malformed origin is rejected by the strict parser → fallback") {
        // A non-IP value (incl. an injection attempt) must NOT round-trip into
        // the audit row — normalize_bare_ip returns empty, so we fall back.
        req.set_gateway_observed_peer("1.2.3.4; rm -rf /");
        REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp).ok());
        const auto row = failure_row();
        CHECK(row.source_ip.empty());
        CHECK(row.detail.find("origin_observed=false") != std::string::npos);
        CHECK(row.detail.find("rm -rf") == std::string::npos); // no junk in evidence
    }

    SECTION("success path also attributes the agent origin (gov QE SHOULD)") {
        // The success audit site (valid token → accepted) shares append_origin_detail.
        auto raw = mint_enrollment_token(h.auth_mgr, "gw-origin-test", /*max_uses=*/1,
                                                      std::chrono::hours(1));
        req.set_enrollment_token(raw);
        req.set_gateway_observed_peer("203.0.113.9");
        REQUIRE(gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        yuzu::server::AuditEvent success_row;
        auto success_rows = h.audit->query({});
        REQUIRE(success_rows.has_value());
        for (const auto& ev : *success_rows) {
            if (ev.result == "success")
                success_row = ev;
        }
        CHECK(success_row.source_ip == "203.0.113.9"); // agent origin on the success row too
        CHECK(success_row.detail.find("gateway_ip=") != std::string::npos);
    }
}

// ── PR3 trust gate: Register CSR-signing callback boundary (#1239 B-2) ──────────
//
// These pin the `agent_cert_signer_` callback at the service-layer enforcement
// boundary — that the Register handler invokes the signer ONLY for an approved
// enrollment that carries a CSR, forwards the raw CSR plus the SERVER-chosen
// agent_id (never a CSR-derived identity), and degrades cleanly when signing is
// unavailable. (The revocation gate and `peer_cert_recognizer_` fire only on a
// PRESENTED client leaf, which requires a real TLS auth context that a unit test
// cannot synthesise — those are exercised by the live boot-test and, for the
// revocation predicate itself, by the sweep tests below + the ca_store
// revocation round-trip. The recognizer's crypto core is covered by
// test_x509_ca's verify_chain cases.)

namespace {

apb::RegisterRequest make_register(const std::string& agent_id, const std::string& csr_pem = "") {
    apb::RegisterRequest req;
    auto* info = req.mutable_info();
    info->set_agent_id(agent_id);
    info->set_hostname("host-" + agent_id);
    info->mutable_platform()->set_os("linux");
    info->mutable_platform()->set_arch("x64");
    info->set_agent_version("0.13.0");
    if (!csr_pem.empty())
        req.set_csr_pem(csr_pem);
    return req;
}

// Match-all auto-approve so a token-less Register falls through to the accept
// (and therefore the CSR-signing) path deterministically.
void install_match_all_auto_approve(GatewayResponseHarness& h) {
    h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::hostname_glob, "*",
                             "match-all (test)", /*enabled=*/true});
}

} // namespace

TEST_CASE("Register: approved CSR reaches the signer with the authenticated agent_id (B-2)",
          "[pg][agent_service][pki][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    install_match_all_auto_approve(h);

    std::string seen_csr, seen_agent_id;
    int signer_calls = 0;
    h.svc.set_agent_cert_signer(
        [&](const std::string& csr, const std::string& agent_id,
            yuzu::server::CertIssuanceSource) -> std::optional<std::pair<std::string, std::string>> {
            ++signer_calls;
            seen_csr = csr;
            seen_agent_id = agent_id;
            return std::make_pair(std::string("LEAF-PEM"), std::string("CHAIN-PEM"));
        });

    grpc::ServerContext ctx;
    // The CSR blob deliberately "claims" a different identity; the service layer
    // must hand the signer the AUTHENTICATED agent_id (the signer is what stamps
    // CN), never anything derived from attacker-controlled CSR bytes.
    auto req = make_register("agent-real", "CSR-claiming-to-be-agent-evil");
    apb::RegisterResponse resp;
    auto st = h.svc.Register(&ctx, &req, &resp);

    REQUIRE(st.ok());
    REQUIRE(resp.accepted());
    REQUIRE(signer_calls == 1);
    REQUIRE(seen_csr == "CSR-claiming-to-be-agent-evil"); // raw CSR forwarded verbatim
    REQUIRE(seen_agent_id == "agent-real");               // server identity, not the CSR's
    REQUIRE(resp.issued_certificate() == "LEAF-PEM");
    REQUIRE(resp.issued_ca_chain() == "CHAIN-PEM");
}

TEST_CASE("Register: signer returning nullopt leaves the agent accepted but cert-less (B-2)",
          "[pg][agent_service][pki][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    install_match_all_auto_approve(h);
    int signer_calls = 0;
    h.svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&,
            yuzu::server::CertIssuanceSource) -> std::optional<std::pair<std::string, std::string>> {
            ++signer_calls;
            return std::nullopt; // signing unavailable / failed
        });

    grpc::ServerContext ctx;
    auto req = make_register("agent-x", "SOME-CSR");
    apb::RegisterResponse resp;
    auto st = h.svc.Register(&ctx, &req, &resp);

    REQUIRE(st.ok());
    REQUIRE(resp.accepted()); // signing failure is non-fatal: agent stays on bootstrap posture
    REQUIRE(signer_calls == 1);
    REQUIRE(resp.issued_certificate().empty());
    REQUIRE(resp.issued_ca_chain().empty());
}

TEST_CASE("Register: a malformed ip_subnet auto-approve rule does not throw out of Register and "
          "approves nothing (#4644)",
          "[pg][agent_service][auto_approve][numeric_params]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    // `std::stoi` on the prefix threw std::invalid_argument out of evaluate(), and Register has
    // no try/catch, so every new-agent registration that reached the auto-approve tier failed
    // (a persisted rule survived restart). A malformed rule now never matches: the agent lands in
    // the pending queue exactly as if no rule matched.
    h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::ip_subnet, "10.0.0.0/abc",
                             "bad prefix", /*enabled=*/true});
    h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::ip_subnet, "10.0.0.0/33",
                             "wide prefix", /*enabled=*/true});

    grpc::ServerContext ctx;
    auto req = make_register("agent-badrule", "A-CSR");
    apb::RegisterResponse resp;
    grpc::Status st;
    REQUIRE_NOTHROW(st = h.svc.Register(&ctx, &req, &resp));
    REQUIRE(st.ok());
    REQUIRE_FALSE(resp.accepted());
    REQUIRE(resp.enrollment_status() == "pending");
}

// ProxyRegister calls AutoApproveEngine::evaluate separately from Register (the gateway path has
// no peer IP, so ip_subnet is evaluated against an empty address), so it needs its own wiring
// coverage: a malformed stored ip_subnet rule must not throw out of it either.
TEST_CASE("ProxyRegister: a malformed ip_subnet auto-approve rule does not throw out of "
          "ProxyRegister and approves nothing (#4644)",
          "[pg][agent_service][auto_approve][numeric_params][gateway]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    for (const char* bad : {"10.0.0.0/abc", "10.0.0.0/33", "10.0.0.0/-0", "10.0.0.0/1e3"})
        h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::ip_subnet, bad,
                                 "bad rule", /*enabled=*/true});

    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id("agent-badrule-gw");
    req.mutable_info()->set_hostname("host-badrule-gw");
    req.mutable_info()->mutable_platform()->set_os("linux");
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.mutable_info()->set_agent_version("0.0.0-test");

    apb::RegisterResponse resp;
    grpc::Status status;
    REQUIRE_NOTHROW(status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp));
    REQUIRE(status.ok());
    CHECK_FALSE(resp.accepted());
    CHECK(resp.enrollment_status() == "pending");
}

TEST_CASE("Register: a pending (unapproved) enrollment never reaches the CSR signer (B-2)",
          "[pg][agent_service][pki][pr3][security]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    // No auto-approve rule + no token → the agent lands in the pending queue and
    // Register returns BEFORE the signing block. A CSR must NOT be signed for an
    // agent the operator has not approved.
    bool signer_called = false;
    h.svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&,
            yuzu::server::CertIssuanceSource) -> std::optional<std::pair<std::string, std::string>> {
            signer_called = true;
            return std::make_pair(std::string("X"), std::string("Y"));
        });

    grpc::ServerContext ctx;
    auto req = make_register("agent-pending", "A-CSR");
    apb::RegisterResponse resp;
    auto st = h.svc.Register(&ctx, &req, &resp);

    REQUIRE(st.ok());
    REQUIRE_FALSE(resp.accepted());
    REQUIRE(resp.enrollment_status() == "pending");
    REQUIRE_FALSE(signer_called);
    REQUIRE(resp.issued_certificate().empty());
}

TEST_CASE("Register: no CSR → signer is not invoked even when wired (B-2)",
          "[pg][agent_service][pki][pr3]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    install_match_all_auto_approve(h);
    bool signer_called = false;
    h.svc.set_agent_cert_signer(
        [&](const std::string&, const std::string&,
            yuzu::server::CertIssuanceSource) -> std::optional<std::pair<std::string, std::string>> {
            signer_called = true;
            return std::make_pair(std::string("X"), std::string("Y"));
        });

    grpc::ServerContext ctx;
    auto req = make_register("agent-nocsr"); // CSR omitted
    apb::RegisterResponse resp;
    auto st = h.svc.Register(&ctx, &req, &resp);

    REQUIRE(st.ok());
    REQUIRE(resp.accepted());
    REQUIRE_FALSE(signer_called);
    REQUIRE(resp.issued_certificate().empty());
}

// ── PR3 H-1: revocation sweep tears down live Subscribe streams (#1239 H-1) ─────
//
// The establishment gate checks revocation once; sweep_revoked() is the
// mechanism that re-evaluates a long-lived stream so a revoked/compromised agent
// stops receiving dispatched commands without waiting for a voluntary reconnect.
// Driving it directly (with a spy predicate standing in for is_peer_cert_revoked)
// exercises the revocation_checker_ decision boundary that the gRPC entry points
// cannot in a unit test.

namespace {

apb::AgentInfo make_agent_info(const std::string& agent_id) {
    apb::AgentInfo info;
    info.set_agent_id(agent_id);
    info.set_hostname("host-" + agent_id);
    info.mutable_platform()->set_os("linux");
    info.mutable_platform()->set_arch("x64");
    info.set_agent_version("0.13.0");
    return info;
}

} // namespace

TEST_CASE("AgentRegistry::sweep_revoked cancels only the revoked, cert-bearing streams (H-1)",
          "[agent_service][pki][pr3][revocation]") {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};

    (void)registry.register_agent(make_agent_info("agent-good"));
    (void)registry.register_agent(make_agent_info("agent-bad"));
    (void)registry.register_agent(make_agent_info("agent-nocert"));

    // Two contexts stand in for live Subscribe streams; TryCancel on a context
    // with no underlying call is a safe no-op (grpc_call_cancel_with_status
    // returns GRPC_CALL_ERROR on a null call), so the sweep logic is exercised
    // without a real RPC.
    grpc::ServerContext ctx_good, ctx_bad, ctx_nocert;
    registry.set_stream("agent-good", nullptr, &ctx_good, "PEM-GOOD");
    registry.set_stream("agent-bad", nullptr, &ctx_bad, "PEM-BAD");
    // No client cert presented → nothing to evaluate, must be skipped.
    registry.set_stream("agent-nocert", nullptr, &ctx_nocert, /*peer_cert_pem=*/"");

    std::vector<std::string> seen;
    auto is_revoked = [&](const std::string& pem) {
        seen.push_back(pem);
        return pem == "PEM-BAD";
    };

    const auto cancelled = registry.sweep_revoked(is_revoked);
    REQUIRE(cancelled.size() == 1);          // only agent-bad
    REQUIRE(cancelled.front() == "agent-bad"); // and it is reported for auditing

    // The predicate saw exactly the two cert-bearing PEMs (order-independent);
    // the no-cert session was never offered to it.
    REQUIRE(seen.size() == 2);
    REQUIRE(std::find(seen.begin(), seen.end(), "PEM-GOOD") != seen.end());
    REQUIRE(std::find(seen.begin(), seen.end(), "PEM-BAD") != seen.end());
    REQUIRE(std::find(seen.begin(), seen.end(), "") == seen.end());
}

TEST_CASE("AgentRegistry::sweep_revoked is a no-op for a null predicate or no revocations (H-1)",
          "[agent_service][pki][pr3][revocation]") {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    (void)registry.register_agent(make_agent_info("agent-1"));
    grpc::ServerContext ctx;
    registry.set_stream("agent-1", nullptr, &ctx, "PEM-1");

    REQUIRE(registry.sweep_revoked(nullptr).empty()); // null predicate → no work
    REQUIRE(registry.sweep_revoked([](const std::string&) { return false; }).empty()); // none revoked
}

TEST_CASE("AgentRegistry::sweep_revoked skips a session whose stream has been cleared (H-1)",
          "[agent_service][pki][pr3][revocation]") {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    (void)registry.register_agent(make_agent_info("agent-1"));
    grpc::ServerContext ctx;
    registry.set_stream("agent-1", nullptr, &ctx, "PEM-1");
    registry.clear_stream("agent-1"); // disconnect → context + pem cleared

    int calls = 0;
    const auto cancelled = registry.sweep_revoked([&](const std::string&) {
        ++calls;
        return true;
    });
    REQUIRE(cancelled.empty()); // no live stream to tear down
    REQUIRE(calls == 0);        // a cleared session is never offered to the predicate
}

TEST_CASE("AgentRegistry::sweep_revoked does NOT cancel a stream whose cert changed "
          "during the off-lock check (H-1 re-check race)",
          "[agent_service][pki][pr3][revocation]") {
    // The predicate runs off stream_mu (it reads ca.db); teardown re-acquires the
    // lock and re-verifies the stored PEM is unchanged. Simulate a reconnection
    // that swaps in a FRESH (non-revoked) leaf between capture and teardown by
    // having the predicate itself mutate the session via set_stream. The sweep
    // must then skip the cancel (the cert it judged revoked is no longer mounted).
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    (void)registry.register_agent(make_agent_info("agent-1"));
    grpc::ServerContext ctx_old, ctx_new;
    registry.set_stream("agent-1", nullptr, &ctx_old, "PEM-OLD");

    int calls = 0;
    auto is_revoked = [&](const std::string& pem) {
        ++calls;
        // First (and only) call: the captured PEM is the revoked one. Before we
        // return true, a "reconnection" swaps in a different, non-revoked leaf.
        if (pem == "PEM-OLD")
            registry.set_stream("agent-1", nullptr, &ctx_new, "PEM-NEW");
        return true; // claim everything revoked — only the re-check should save it
    };

    const auto cancelled = registry.sweep_revoked(is_revoked);
    REQUIRE(calls == 1);          // evaluated the originally-captured leaf
    REQUIRE(cancelled.empty());   // but the re-check saw PEM-NEW != PEM-OLD → no cancel
}

// ── #3261: notification/webhook/offload emission with wired stores ────────
//
// #3261 fixed a boot-wiring bug where the three set_notification_store /
// set_webhook_store / set_offload_target_store calls in ServerImpl's
// constructor ran before their stores were constructed, so the guards were
// guaranteed-false and every AgentServiceImpl emission on these three paths
// (Register, Subscribe, process_gateway_response) was silently dead. The
// source-scan regression guard (test_store_wiring_order.cpp) proves the
// ORDERING is now correct; these two tests prove the RECEIVING MACHINERY
// actually works once wired, driving process_gateway_response end-to-end
// into real (SQLite in-memory / PG-templated) stores.

namespace {

/// Minimal harness: a real AgentServiceImpl with no stores wired at
/// construction. process_gateway_response's response_store_/analytics_store_/
/// notification_store_/webhook_store_/offload_target_store_/
/// execution_tracker_ branches are all independently null-guarded
/// (agent_service_impl.cpp), so a bare AgentServiceImpl by itself needs no
/// PG dependency — EventSinkScope below is what actually pulls one in now
/// that WebhookStore is Postgres-backed (ADR-0057); every TEST_CASE that
/// constructs one is tagged [pg].
struct BareServiceHarness {
    yuzu::MetricsRegistry metrics;
    EventBus bus;
    AgentRegistry registry{bus, metrics};
    yuzu::server::auth::AuthManager auth_mgr;
    yuzu::server::auth::AutoApproveEngine auto_approve;
    AgentServiceImpl svc{registry,
                         bus,
                         /*require_client_identity=*/false,
                         auth_mgr,
                         auto_approve,
                         metrics,
                         /*gateway_mode=*/false};
    // WS-6 6.2: only the tests that drive Register/enrollment need an AuthDB;
    // attach lazily so the many that don't stay PG-free. Declared LAST so it
    // destructs FIRST — but auth_mgr only holds a non-owning pointer it never
    // dereferences during destruction.
    std::unique_ptr<yuzu::test::AuthDbPgShared> auth_db;
    void attach_auth_db() {
        auth_db = std::make_unique<yuzu::test::AuthDbPgShared>();
        auth_mgr.set_auth_db(auth_db->get());
    }
    // A PRIVATE database (not the process-shared clone) for tests that must
    // break the schema (DDL would poison every later shared-fixture test).
    std::unique_ptr<yuzu::test::AuthDbPg> auth_db_isolated;
    void attach_isolated_auth_db() {
        auth_db_isolated = std::make_unique<yuzu::test::AuthDbPg>();
        auth_mgr.set_auth_db(auth_db_isolated->get());
    }
};

/// MEMBER ORDER LOAD-BEARING, same contract as TrackerScope above: the dtor
/// must null both borrowed-pointer setters before the stores it borrowed
/// from destruct. #3261 governance hardening: WebhookStore/OffloadTargetStore
/// now dispatch deliveries through a bounded StoreWorkerPool instead of a
/// raw detached std::thread (store_worker_pool.hpp), so this scope's dtor
/// calls quiesce() before reset() below — a real, bounded guarantee that no
/// delivery thread is still touching the store, not merely an inference
/// from every test polling get_deliveries() to completion first (which was
/// the whole story before the pool existed, and left a narrow gap if a
/// REQUIRE failed mid-poll and unwound straight into this destructor).
struct EventSinkScope {
    // Both self-contained (skip-if-no-PG, own their own ephemeral DB/keys
    // dir) — see test_webhook_store_pg_helper.hpp /
    // test_offload_target_store_pg_helper.hpp. Declared FIRST so they
    // destruct LAST (reverse declaration order): harmless either way since
    // webhooks and offloads share no state, but matches each shared
    // helper's own "declare before what borrows it" convention.
    yuzu::test::WebhookStorePg webhooks;
    yuzu::test::OffloadTargetStorePg offloads;
    AgentServiceImpl* svc{nullptr};

    explicit EventSinkScope(AgentServiceImpl& s) : svc(&s) {
        svc->set_webhook_store(webhooks.get());
        svc->set_offload_target_store(offloads.get());
    }
    ~EventSinkScope() {
        if (svc) {
            svc->set_webhook_store(nullptr);
            svc->set_offload_target_store(nullptr);
        }
        // #3261 governance hardening (cpp-expert SHOULD, Gate 3): the old
        // version of this comment argued destruction was safe because
        // every test using this scope polls get_deliveries() to
        // completion first — true on the success path, but a REQUIRE
        // failure mid-poll unwinds straight into this destructor with a
        // detached delivery thread potentially still in flight. quiesce()
        // makes that argument unconditional instead of relying on test
        // discipline: it blocks (bounded) until every queued/in-flight
        // delivery on the pool has actually finished, so reset() below is
        // always safe regardless of how this scope exits.
        webhooks->quiesce(std::chrono::seconds(5));
        offloads->quiesce(std::chrono::seconds(5));
        // webhooks (WebhookStorePg) and offloads (OffloadTargetStorePg)
        // both destruct after this body returns, via their own member
        // order — no explicit .reset() available/needed (they are value
        // members, not unique_ptr).
    }

    EventSinkScope(const EventSinkScope&) = delete;
    EventSinkScope& operator=(const EventSinkScope&) = delete;
};

/// Poll `get` (a `get_deliveries`-shaped callable) up to 5s for at least
/// `min_count` results — matches the deterministic-without-a-fixed-sleep
/// idiom already established for detached delivery threads in
/// test_offload_target_store.cpp's batch_size test. Default `min_count=1`
/// preserves the original "wait for non-empty" behavior for existing
/// callers; a caller re-polling after a second delivery (e.g. a reconnect
/// firing a second `agent.registered`) passes 2 so it does not observe a
/// stale still-size-1 result and stop waiting too early.
template <typename Get>
auto poll_deliveries(Get get, std::size_t min_count = 1) {
    constexpr auto kPollDeadline = std::chrono::seconds(5);
    auto start = std::chrono::steady_clock::now();
    decltype(get()) rows;
    while (std::chrono::steady_clock::now() - start < kPollDeadline) {
        rows = get();
        if (rows.size() >= min_count)
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return rows;
}

} // namespace

TEST_CASE("process_gateway_response: wired webhook + offload sinks receive "
          "execution.completed (#3261)",
          "[pg][agent_service][issue3261]") {
    BareServiceHarness h;
    EventSinkScope sinks(h.svc);

    auto wh_id_result =
        sinks.webhooks->create_webhook("http://127.0.0.1:1/hook", "execution.completed", "s3cret");
    REQUIRE(wh_id_result.has_value());
    auto wh_id = *wh_id_result;
    REQUIRE(wh_id > 0);
    // batch_size=2 so the single event fired below buffers deterministically
    // instead of dispatching immediately (test_offload_target_store.cpp's
    // batch_size>1 idiom) — proves fire_event ran without racing a
    // detached-thread dispatch.
    auto off_result = sinks.offloads->create_target(
        "t1", "http://127.0.0.1:1/off", OffloadAuthType::None, "", "execution.completed",
        /*batch_size=*/2);
    REQUIRE(off_result.has_value());
    auto off_id = *off_result;

    auto resp = GatewayResponseHarness::make_response("cmd-hook-1", apb::CommandResponse::SUCCESS,
                                                        /*output=*/"done", /*exit_code=*/0);
    h.svc.process_gateway_response("agent-1", resp);

    // Buffered, not yet dispatched.
    CHECK(sinks.offloads->get_deliveries(off_id).empty());
    sinks.offloads->flush_all();

    // Neither sink is touched again after this point in this test case, so
    // quiesce() (a real CV-based wait, not a timing assumption) is safe
    // here — PR review finding (important): the sleep_for+poll idiom
    // poll_deliveries() below implements is genuinely necessary at LATER,
    // multi-delivery call sites (e.g. the reauth test), where quiesce()
    // would permanently close the pool before a second delivery could
    // ever fire — but was unnecessary at this first-use site.
    REQUIRE(sinks.offloads->quiesce(std::chrono::seconds(5)));
    REQUIRE(sinks.webhooks->quiesce(std::chrono::seconds(5)));

    auto off_deliveries = sinks.offloads->get_deliveries(off_id);
    REQUIRE(off_deliveries.size() == 1);
    CHECK(off_deliveries[0].event_count == 1);
    CHECK(off_deliveries[0].payload.find("execution.completed") != std::string::npos);
    CHECK(off_deliveries[0].payload.find("cmd-hook-1") != std::string::npos);

    auto wh_deliveries = sinks.webhooks->get_deliveries(wh_id);
    REQUIRE(wh_deliveries.size() == 1);
    CHECK(wh_deliveries[0].event_type == "execution.completed");
    CHECK(wh_deliveries[0].payload.find("cmd-hook-1") != std::string::npos);
    CHECK(wh_deliveries[0].payload.find("agent-1") != std::string::npos);
}

namespace {

// NotificationStore is Postgres-backed (ADR-0006 Wave 2) — shares the
// "notifstore" template key with test_notification_store.cpp (identical
// setup: construct-and-scope-destruct a single NotificationStore).
yuzu::test::PgTestTemplate notif_tpl{"notifstore", [](const std::string& dsn) {
                                         PgPool pool{{.conninfo = dsn, .size = 1}};
                                         NotificationStore store{pool};
                                         if (!store.is_open())
                                             throw std::runtime_error(
                                                 "notification template: store failed to migrate");
                                     }};

/// Same drain -> null -> reset discipline as TrackerScope/EventSinkScope
/// above, for a NotificationStore already cloned from notif_tpl by the
/// caller (mirrors GatewayResponseHarness's own PgPool-by-reference shape).
struct NotificationScope {
    std::unique_ptr<NotificationStore> store;
    AgentServiceImpl* svc{nullptr};

    NotificationScope(AgentServiceImpl& s, pg::PgPool& pool) : svc(&s) {
        store = std::make_unique<NotificationStore>(pool);
        REQUIRE(store->is_open());
        svc->set_notification_store(store.get());
    }
    ~NotificationScope() {
        if (svc)
            svc->set_notification_store(nullptr);
        store.reset();
    }

    NotificationScope(const NotificationScope&) = delete;
    NotificationScope& operator=(const NotificationScope&) = delete;
};

} // namespace

TEST_CASE("process_gateway_response: wired notification store receives an "
          "Execution Failed row on a non-SUCCESS response (#3261)",
          "[pg][agent_service][issue3261]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);

    YUZU_REQUIRE_PG_DB_TPL(ndb, notif_tpl);
    PgPool npool{{.conninfo = ndb.dsn(), .size = 4}};
    NotificationScope nscope(h.svc, npool);

    apb::CommandResponse resp;
    resp.set_command_id("cmd-fail-1");
    resp.set_status(apb::CommandResponse::FAILURE);
    resp.mutable_error()->set_message("boom");
    h.svc.process_gateway_response("agent-9", resp);

    auto rows = nscope.store->list_all();
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].level == "error");
    CHECK(rows[0].title == "Execution Failed");
    CHECK(rows[0].message.find("cmd-fail-1") != std::string::npos);
    CHECK(rows[0].message.find("agent-9") != std::string::npos);
    CHECK(rows[0].message.find("boom") != std::string::npos);
}

// ── #3261 governance hardening (Gate 3 quality-engineer SHOULD) ────────────
//
// The two TEST_CASEs above exercise process_gateway_response's wiring but
// never Register/Subscribe's own notification/webhook/offload logic — which,
// being downstream of the SAME construction-order bug, had never executed
// in any test or production boot until #3261's fix. This closes that gap,
// and doubles as the regression test for the reauth-suppression fix
// (agent_service_impl.cpp Register handler): "Agent Enrolled" must fire
// once, on first enrollment only; `agent.registered` webhook/offload must
// fire on EVERY Register, including a reconnect, per the documented
// contract (docs/user-manual/rest-api.md's webhook/offload sections).

TEST_CASE("Register: notification fires once on first enrollment; webhook/offload "
          "fire again on a reconnect (#3261)",
          "[pg][agent_service][issue3261]") {
    YUZU_REQUIRE_PG_DB_TPL(ndb, notif_tpl);
    PgPool npool{{.conninfo = ndb.dsn(), .size = 4}};

    BareServiceHarness h;
    h.attach_auth_db();
    h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::hostname_glob, "*",
                             "match-all (test)", /*enabled=*/true});
    EventSinkScope sinks(h.svc);
    NotificationScope nscope(h.svc, npool);

    auto wh_id_result =
        sinks.webhooks->create_webhook("http://127.0.0.1:1/hook", "agent.registered", "");
    REQUIRE(wh_id_result.has_value());
    auto wh_id = *wh_id_result;
    REQUIRE(wh_id > 0);
    auto off_result = sinks.offloads->create_target("t1", "http://127.0.0.1:1/off",
                                                    OffloadAuthType::None, "", "agent.registered",
                                                    /*batch_size=*/1);
    REQUIRE(off_result.has_value());
    auto off_id = *off_result;

    auto req = make_register("reauth-test-agent");

    // First Register: genuinely new agent.
    apb::RegisterResponse resp1;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &resp1).ok());
    REQUIRE(resp1.accepted());

    auto notifs = nscope.store->list_all();
    REQUIRE(notifs.size() == 1);
    CHECK(notifs[0].title == "Agent Enrolled");
    CHECK(notifs[0].message.find("reauth-test-agent") != std::string::npos);

    auto wh_after_first = poll_deliveries([&] { return sinks.webhooks->get_deliveries(wh_id); });
    REQUIRE(wh_after_first.size() == 1);
    auto off_after_first =
        poll_deliveries([&] { return sinks.offloads->get_deliveries(off_id); });
    REQUIRE(off_after_first.size() == 1);

    // Second Register with the SAME agent_id: a reconnect.
    // auth_mgr_.get_pending_status() now returns approved, so is_reauth
    // becomes true inside Register.
    apb::RegisterResponse resp2;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &resp2).ok());

    // Notification: unchanged. A regression here (the pre-#3261-fix shape,
    // just newly visible) would flood the unreaper'd notification feed on
    // every fleet-wide restart (Gate 4 happy-path/unhappy-path UP-3).
    auto notifs_after_reauth = nscope.store->list_all();
    CHECK(notifs_after_reauth.size() == 1);

    // Webhook/offload: DO fire again, matching the documented contract.
    auto wh_after_reauth =
        poll_deliveries([&] { return sinks.webhooks->get_deliveries(wh_id); }, /*min_count=*/2);
    CHECK(wh_after_reauth.size() == 2);
    auto off_after_reauth =
        poll_deliveries([&] { return sinks.offloads->get_deliveries(off_id); }, /*min_count=*/2);
    CHECK(off_after_reauth.size() == 2);
}

// ── #6352: a returning approved agent id keeps its management-group memberships ─────────
//
// The Register-side half of the returning-id question. Registering is not membership-neutral for
// the ROOT group only: Register's one membership write is add_member(root) (agent_service_impl.cpp,
// after register_agent). A returning id with an approved enrolment row takes the fast path (no token,
// no approval), so every non-root membership it already had is still in place afterwards. Driven
// through the real service with a real Postgres ManagementGroupStore; only the transport context is
// null. The first half (two Registers leave the non-root groups in place) is a characterisation
// that passes before the decommission fix; the decommission tail pins the behaviour after it.
TEST_CASE("Register: a returning approved id keeps its non-root groups until decommission",
          "[pg][agent_service][management_group][decommission]") {
    yuzu::test::ManagementGroupStorePg mg_bundle;
    yuzu::server::ManagementGroupStore& mg = *mg_bundle;

    BareServiceHarness h;
    h.attach_auth_db();
    h.auto_approve.add_rule({yuzu::server::auth::AutoApproveRuleType::hostname_glob, "*",
                             "match-all (test)", /*enabled=*/true});
    h.svc.set_mgmt_group_store(&mg);

    // The root group is created by ServerImpl at boot (server.cpp: "Ensure root 'All Devices' group
    // exists"), not by the store migration, so a bare store has none and add_member(root) would
    // violate the group foreign key. Bootstrap it the way the server does.
    {
        yuzu::server::ManagementGroup root;
        root.id = yuzu::server::ManagementGroupStore::kRootGroupId;
        root.name = "All Devices";
        root.membership_type = "dynamic";
        root.scope_expression = "*";
        root.created_by = "system";
        REQUIRE(mg.create_group(root).has_value());
    }
    auto make = [&](const char* name) {
        yuzu::server::ManagementGroup g;
        g.name = name;
        g.membership_type = "static";
        auto id = mg.create_group(g);
        REQUIRE(id.has_value());
        return *id;
    };
    const auto g1 = make("Returning one");
    const auto g2 = make("Returning two");

    auto req = make_register("returning-agent");

    // First Register: a new agent. It enrols, and Register adds it to the root group.
    apb::RegisterResponse first;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &first).ok());
    REQUIRE(first.accepted());

    // Remove the match-all auto-approve rule now that the agent is enrolled. The approved-row fast
    // path already runs before auto-approve, so this does not change today's outcome; it makes the
    // second and third Register below fail loudly, rather than be quietly re-approved, on the day a
    // change stops taking the fast path (for example un-enrolling on decommission).
    REQUIRE(!h.auto_approve.list_rules().empty());
    (void)h.auto_approve.remove_rule(0);
    REQUIRE(h.auto_approve.list_rules().empty());

    REQUIRE(mg.add_member(g1, "returning-agent").has_value());
    REQUIRE(mg.add_member(g2, "returning-agent").has_value());

    auto sorted_groups = [&] {
        auto g = mg.get_agent_groups("returning-agent");
        REQUIRE(g.has_value());
        std::vector<std::string> v = *g;
        std::sort(v.begin(), v.end());
        return v;
    };
    std::vector<std::string> want{yuzu::server::ManagementGroupStore::kRootGroupId, g1, g2};
    std::sort(want.begin(), want.end());
    REQUIRE(sorted_groups() == want);

    // The enrolment row is approved, so the next Register takes the fast path.
    auto status = h.auth_mgr.get_pending_status("returning-agent");
    REQUIRE(status.has_value());
    REQUIRE(status->has_value());
    CHECK(**status == yuzu::server::auth::PendingStatus::approved);

    // Second Register with the same id: accepted with no token, and no membership is lost.
    apb::RegisterResponse again;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &again).ok());
    CHECK(again.accepted());
    CHECK(sorted_groups() == want);

    // After the fix: decommission removes every membership, but it does NOT un-enrol the agent. The
    // enrolment row is still approved, so the same id is accepted again on the fast path, and its
    // Register re-adds the ROOT group only. The un-enrol change is a planned follow-up.
    yuzu::server::AgentDecommission cascade{
        yuzu::server::AgentDecommissionStores{.management_group_memberships = &mg}};
    const auto decom = cascade.decommission("returning-agent");
    CHECK(decom.ok());
    CHECK(decom.deleted == 1);
    auto after = mg.get_agent_groups("returning-agent");
    REQUIRE(after.has_value());
    CHECK(after->empty());
    auto still = h.auth_mgr.get_pending_status("returning-agent");
    REQUIRE(still.has_value());
    REQUIRE(still->has_value());
    CHECK(**still == yuzu::server::auth::PendingStatus::approved); // not un-enrolled

    apb::RegisterResponse third;
    REQUIRE(h.svc.Register(/*context=*/nullptr, &req, &third).ok());
    CHECK(third.accepted());
    CHECK(sorted_groups() ==
          std::vector<std::string>{yuzu::server::ManagementGroupStore::kRootGroupId});
}

// ── Metric: the delivery drop counters and pool gauges, registered and pre-seeded ──
//
// Exercises `register_delivery_pool_metrics` and `publish_delivery_pool` (delivery_pool_metrics.hpp),
// the one definition server.cpp's boot path and its 15 s tick call. describe() alone only writes
// HELP/TYPE metadata and does not materialise a series, so without the pre-seed a fresh server
// exposes none of these series until the first drop, which breaks absent()-based alerting
// (adversarial-review round 2 of #3261). This does not construct a ServerImpl (too heavyweight for
// a unit test), so that server.cpp calls those two functions with the right store labels is pinned
// separately by the lexical wiring test, test_delivery_pool_metrics_wiring_lexical.cpp. The other
// four webhook/offload counters (success, failed, secret_unavailable, ...) are pre-seeded by a
// loop in server.cpp that no unit test reaches.
TEST_CASE("Delivery pool metrics: both drop reasons and both store gauges are present at 0 after "
          "registration, and there is no bare drop series",
          "[agent_service][issue3261][metrics]") {
    yuzu::MetricsRegistry reg;
    yuzu::server::register_delivery_pool_metrics(reg);
    const std::string text = reg.serialize();
    for (const char* name : {"yuzu_server_webhook_delivery_dropped_total",
                             "yuzu_server_offload_delivery_dropped_total"}) {
        for (const char* reason : {"queue_full", "quiescing"}) {
            CHECK(reg.counter(name, {{"reason", reason}}).value() == 0.0);
            CHECK(text.find(std::string(name) + "{reason=\"" + reason + "\"} 0") !=
                  std::string::npos);
        }
        // The earlier unlabelled series must not be exposed alongside the labelled ones. A
        // sample line starts at a line boundary; "# HELP <name> ..." and "# TYPE <name> ..."
        // lines do not, so anchor on the newline.
        CHECK(("\n" + text).find("\n" + std::string(name) + " ") == std::string::npos);
    }
    for (const char* name : {"yuzu_server_delivery_pool_pending",
                             "yuzu_server_delivery_pool_capacity"})
        for (const char* store : {"webhook", "offload"})
            CHECK(text.find(std::string(name) + "{store=\"" + store + "\"} 0") !=
                  std::string::npos);
}

TEST_CASE("Delivery pool metrics: publish sets pending and capacity, and a store that is not open "
          "reads 0",
          "[agent_service][issue3261][metrics]") {
    yuzu::MetricsRegistry reg;
    yuzu::server::register_delivery_pool_metrics(reg);
    const auto pending = [&](const char* store) {
        return reg.gauge("yuzu_server_delivery_pool_pending", {{"store", store}}).value();
    };
    const auto capacity = [&](const char* store) {
        return reg.gauge("yuzu_server_delivery_pool_capacity", {{"store", store}}).value();
    };

    yuzu::server::publish_delivery_pool(reg, "webhook", /*open=*/true, 210, 260);
    yuzu::server::publish_delivery_pool(reg, "offload", /*open=*/true, 3, 260);
    CHECK(pending("webhook") == 210.0);
    CHECK(capacity("webhook") == 260.0);
    CHECK(pending("offload") == 3.0);

    // The store closes: both gauges go back to 0 rather than keeping the last reading.
    yuzu::server::publish_delivery_pool(reg, "webhook", /*open=*/false, 210, 260);
    CHECK(pending("webhook") == 0.0);
    CHECK(capacity("webhook") == 0.0);
    CHECK(pending("offload") == 3.0); // the other store is untouched
}

TEST_CASE("typed_inventory_sources: app_usage is a typed source (PR7b.3 guard)",
          "[server][inventory][typed]") {
    // Pins the byte-identical hunk this package and ws-7b2's p2.2 both add to
    // typed_inventory_sources.hpp — a distinct TEST_CASE name from ws-7b2's
    // own gateway-composition case so both survive the trivial merge when
    // the second of the two lands.
    CHECK(yuzu::server::is_typed_inventory_source("app_usage"));
    CHECK(yuzu::server::is_typed_inventory_source("installed_software"));
    CHECK(yuzu::server::is_typed_inventory_source("app_perf"));
    CHECK(yuzu::server::is_typed_inventory_source("device_ci"));
    CHECK(yuzu::server::is_typed_inventory_source("software_licensing"));
}

TEST_CASE("typed_inventory_sources: one list drives the predicate, and certificate_inventory "
          "is reserved before its seam exists (ADR-0070 D12)",
          "[server][inventory][typed]") {
    using yuzu::server::is_typed_inventory_source;
    using yuzu::server::kTypedInventorySources;
    // The predicate (gateway skip), the boot purge and the read filter all iterate
    // kTypedInventorySources. Pin the exact set, so removing or renaming a source
    // fails here rather than silently reopening that source's generic read.
    static_assert(kTypedInventorySources.size() == 8);
    for (const auto name : {"installed_software", "app_perf", "device_ci", "software_licensing",
                            "app_usage", "certificate_inventory", "protection", "os_support"})
        CHECK(is_typed_inventory_source(name));
    CHECK(is_typed_inventory_source("certificate_inventory"));
    static_assert(is_typed_inventory_source("certificate_inventory"));
    // A generic source and near-misses are not typed.
    CHECK_FALSE(is_typed_inventory_source("custom_source"));
    CHECK_FALSE(is_typed_inventory_source("certificates"));
    CHECK_FALSE(is_typed_inventory_source(""));
    CHECK_FALSE(is_typed_inventory_source("App_Usage"));
}

// ── WS-6 6.2 — token SHAPE pre-check + descriptive-field sanitising ─────────

TEST_CASE("enrollment_token_shape_valid: exactly 64 lowercase hex, nothing else",
          "[agent_service][enrollment][shape]") {
    using yuzu::server::enrollment_token_shape_valid;
    const std::string good(64, 'a');
    CHECK(enrollment_token_shape_valid(good));
    CHECK(enrollment_token_shape_valid("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    CHECK_FALSE(enrollment_token_shape_valid(""));
    CHECK_FALSE(enrollment_token_shape_valid(std::string(63, 'a')));
    CHECK_FALSE(enrollment_token_shape_valid(std::string(65, 'a')));
    CHECK_FALSE(enrollment_token_shape_valid(std::string(64, 'A')));         // uppercase
    CHECK_FALSE(enrollment_token_shape_valid(std::string(63, 'a') + "g"));   // non-hex
    CHECK_FALSE(enrollment_token_shape_valid(std::string(63, 'a') + " "));
    std::string with_nul = good;
    with_nul[10] = '\0';
    CHECK_FALSE(enrollment_token_shape_valid(with_nul));
}

TEST_CASE("sanitize_enrollment_text: drops NULs, truncates on a UTF-8 boundary",
          "[agent_service][enrollment][shape]") {
    using yuzu::server::sanitize_enrollment_text;
    const auto cap = yuzu::server::auth::kMaxEnrollmentTextLength;
    CHECK(sanitize_enrollment_text("host-1") == "host-1");
    CHECK(sanitize_enrollment_text(std::string{"a\0b\0c", 5}) == "abc");
    CHECK(sanitize_enrollment_text(std::string(cap, 'x')) == std::string(cap, 'x'));
    CHECK(sanitize_enrollment_text(std::string(cap + 500, 'x')).size() == cap);
    // A 2-byte code point straddling the cap must be dropped whole, never split:
    // (cap-1) ASCII bytes + U+00E9 (0xC3 0xA9) => 257 bytes; cut back to cap-1.
    const std::string straddle = std::string(cap - 1, 'x') + "\xC3\xA9";
    const auto cut = sanitize_enrollment_text(straddle);
    CHECK(cut == std::string(cap - 1, 'x'));
    // A code point that fits exactly is kept.
    const std::string fits = std::string(cap - 2, 'x') + "\xC3\xA9";
    CHECK(sanitize_enrollment_text(fits) == fits);
}

namespace {
/// Register request for a first-time agent with a caller-chosen token and
/// hostname/os (the fields under test).
apb::RegisterRequest make_token_register(const std::string& agent_id, const std::string& token,
                                         const std::string& hostname = "host",
                                         const std::string& os = "linux") {
    apb::RegisterRequest req;
    req.mutable_info()->set_agent_id(agent_id);
    req.mutable_info()->set_hostname(hostname);
    req.mutable_info()->mutable_platform()->set_os(os);
    req.mutable_info()->mutable_platform()->set_arch("x86_64");
    req.mutable_info()->set_agent_version("0.0.0-test");
    req.set_enrollment_token(token);
    return req;
}

/// Junk tokens, each invalid for a DIFFERENT shape reason.
std::vector<std::pair<std::string, std::string>> bad_shape_tokens() {
    std::string with_nul(64, 'a');
    with_nul[5] = '\0';
    return {{"uppercase", std::string(64, 'A')},
            {"63 chars", std::string(63, 'a')},
            {"65 chars", std::string(65, 'a')},
            {"non-hex", std::string(63, 'a') + "z"},
            {"embedded NUL", with_nul},
            {"human junk", "clearly-invalid-token"}};
}
} // namespace

TEST_CASE("Register: a shape-invalid token gets the uniform rejection WITHOUT reaching the "
          "consume store call (WS-6 6.2)",
          "[pg][agent_service][register][enrollment][shape]") {
    BareServiceHarness h;
    h.attach_isolated_auth_db();
    h.auth_mgr.set_metrics_registry(&h.metrics);

    // Break ONLY the token table. The pending-agents fast-path read still works, so
    // every outcome below is decided by the shape check vs the consume call.
    {
        auto lease = h.auth_db_isolated->pool().try_acquire_for(std::chrono::seconds(2));
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "DROP TABLE auth.enrollment_tokens",
                                              std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }

    for (const auto& [why, token] : bad_shape_tokens()) {
        INFO("shape-invalid token: " << why);
        auto req = make_token_register("shape-agent", token);
        apb::RegisterResponse resp;
        auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
        // The UNIFORM rejection — not UNAVAILABLE, which a consume attempt against the
        // broken table would have produced.
        REQUIRE(status.ok());
        CHECK_FALSE(resp.accepted());
        CHECK(resp.enrollment_status() == "denied");
        CHECK(resp.reject_reason() ==
              std::string(yuzu::server::kEnrollmentTokenRejectionPublicMessage));
    }
    // Same audit/metric class as a well-formed token that matched nothing.
    CHECK(h.metrics
              .counter("yuzu_enrollment_token_rejected_total", {{"variant", "not_found"}})
              .value() == static_cast<double>(bad_shape_tokens().size()));
    // No consume-op degrade was ever counted: the store call was never made.
    CHECK(h.metrics
              .counter("yuzu_auth_enrollment_store_degrade_total",
                       {{"op", "consume"}, {"reason", "query_error"}})
              .value() == 0.0);

    // Control: a WELL-FORMED (but unknown) token does reach the consume call, which
    // fails closed on the broken table -> gRPC UNAVAILABLE, never accepted=false.
    auto ok_shape = make_token_register("shape-agent", std::string(64, 'a'));
    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &ok_shape, &resp);
    CHECK(status.error_code() == grpc::StatusCode::UNAVAILABLE);
    CHECK(h.metrics
              .counter("yuzu_auth_enrollment_store_degrade_total",
                       {{"op", "consume"}, {"reason", "query_error"}})
              .value() == 1.0);
}

TEST_CASE("ProxyRegister: a shape-invalid token gets the uniform rejection WITHOUT reaching the "
          "consume store call (WS-6 6.2)",
          "[pg][agent_service][register][enrollment][gateway][shape]") {
    using yuzu::server::detail::GatewayUpstreamServiceImpl;
    BareServiceHarness h;
    h.attach_isolated_auth_db();
    h.auth_mgr.set_metrics_registry(&h.metrics);
    GatewayUpstreamServiceImpl gateway_svc{h.registry, h.bus, h.auth_mgr, h.auto_approve,
                                           &h.metrics};
    {
        auto lease = h.auth_db_isolated->pool().try_acquire_for(std::chrono::seconds(2));
        REQUIRE(lease);
        REQUIRE(yuzu::server::pg::exec_params(lease.get(), "DROP TABLE auth.enrollment_tokens",
                                              std::vector<std::string>{})
                    .status() == PGRES_COMMAND_OK);
    }
    for (const auto& [why, token] : bad_shape_tokens()) {
        INFO("shape-invalid token: " << why);
        auto req = make_token_register("gw-shape-agent", token);
        apb::RegisterResponse resp;
        auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &req, &resp);
        REQUIRE(status.ok());
        CHECK_FALSE(resp.accepted());
        CHECK(resp.enrollment_status() == "denied");
        CHECK(resp.reject_reason() ==
              std::string(yuzu::server::kEnrollmentTokenRejectionPublicMessage));
    }
    CHECK(h.metrics
              .counter("yuzu_enrollment_token_rejected_total", {{"variant", "not_found"}})
              .value() == static_cast<double>(bad_shape_tokens().size()));
    CHECK(h.metrics
              .counter("yuzu_auth_enrollment_store_degrade_total",
                       {{"op", "consume"}, {"reason", "query_error"}})
              .value() == 0.0);

    auto ok_shape = make_token_register("gw-shape-agent", std::string(64, 'a'));
    apb::RegisterResponse resp;
    auto status = gateway_svc.ProxyRegister(/*context=*/nullptr, &ok_shape, &resp);
    CHECK(status.error_code() == grpc::StatusCode::UNAVAILABLE);
}

TEST_CASE("Register: over-long / NUL-bearing descriptive fields are SANITISED, not refused "
          "(token path and pending path) (WS-6 6.2)",
          "[pg][agent_service][register][enrollment][shape]") {
    BareServiceHarness h;
    h.attach_auth_db();
    const std::string long_host(1000, 'h');
    const std::string nul_os{"li\0nux", 6};

    // Token path: a valid single-use token still enrolls the agent.
    auto raw = mint_enrollment_token(h.auth_mgr, "sanitize", /*max_uses=*/1, std::chrono::hours(1));
    auto req = make_token_register("sanitize-token-agent", raw, long_host, nul_os);
    apb::RegisterResponse resp;
    auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);
    REQUIRE(status.ok());
    CHECK(resp.accepted());

    // Pending path: an unenrolled, token-less agent is queued (not INVALID_ARGUMENT).
    auto req2 = make_token_register("sanitize-pending-agent", "", long_host, nul_os);
    apb::RegisterResponse resp2;
    auto status2 = h.svc.Register(/*context=*/nullptr, &req2, &resp2);
    REQUIRE(status2.ok());
    CHECK_FALSE(resp2.accepted());
    CHECK(resp2.enrollment_status() == "pending");

    auto rows = h.auth_mgr.list_pending_agents();
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 2);
    for (const auto& a : *rows) {
        INFO("agent " << a.agent_id);
        CHECK(a.hostname == std::string(yuzu::server::auth::kMaxEnrollmentTextLength, 'h'));
        CHECK(a.os == "linux"); // NUL dropped, not truncated-at-NUL
    }

    // agent_id keeps its HARD reject (identity, not description).
    auto req3 = make_token_register(std::string("bad\0id", 6), "", "h", "linux");
    apb::RegisterResponse resp3;
    auto status3 = h.svc.Register(/*context=*/nullptr, &req3, &resp3);
    CHECK(status3.error_code() == grpc::StatusCode::INVALID_ARGUMENT);
}

// ── WP01 — proof of identity when an already-enrolled agent id re-registers ─────────────────────
//
// Both ingest paths (direct Register, gateway ProxyRegister) used to jump `approved -> enrolled` on
// the caller-supplied info.agent_id alone. They now run ONE decision (agent_reregistration_gate.hpp,
// applied by agent_reregistration_apply.hpp). These tests drive both handlers against a real
// Postgres-backed enrollment store with a fake leaf-state source (the ca_store read itself is
// pinned in test_ca_store.cpp). A unit test cannot build a gRPC auth context with a peer
// certificate, so the direct path's "the presented leaf proves this id" is the
// override_cert_proof_for_test seam; the gateway path's evidence is the real witnessed-PEM field.

namespace {

namespace wp01 {
using yuzu::server::AgentIdentityHooks;
using yuzu::server::AgentLeafState;
using yuzu::server::ReregistrationProofMode;
using yuzu::server::detail::GatewayUpstreamServiceImpl;

struct HookProbe {
    AgentLeafState state{.has_live = true, .has_revoked_unexpired = false};
    bool lookup_fails = false;
    bool witnessed_proves = false; // what attested_leaf_proves answers
    bool witness_throws = false;
    bool supersede_fails = false;
    bool csr_matches = false; // does recorded_leaf_for_csr find the leaf
    bool csr_throws = false;
    bool csr_lookup_fails = false;
    int csr_calls = 0;
    int lookups = 0;
    int witness_calls = 0;
    std::vector<std::string> witnessed_pems;
    std::vector<std::pair<std::string, std::string>> superseded; // (agent_id, new cert PEM)
};

std::shared_ptr<AgentIdentityHooks> make_hooks(HookProbe& p) {
    auto hooks = std::make_shared<AgentIdentityHooks>();
    hooks->leaf_state = [&p](const std::string&) -> std::expected<AgentLeafState, std::string> {
        ++p.lookups;
        if (p.lookup_fails)
            return std::unexpected(std::string("ca store down"));
        return p.state;
    };
    hooks->attested_leaf_proves = [&p](const std::string& pem, const std::string&) {
        ++p.witness_calls;
        p.witnessed_pems.push_back(pem);
        if (p.witness_throws)
            throw std::runtime_error("boom");
        return p.witnessed_proves;
    };
    hooks->recorded_leaf_for_csr = [&p](const std::string&, const std::string& id)
        -> std::expected<std::optional<std::pair<std::string, std::string>>, std::string> {
        ++p.csr_calls;
        if (p.csr_throws)
            throw std::runtime_error("boom");
        if (p.csr_lookup_fails)
            return std::unexpected(std::string("ca store down"));
        if (!p.csr_matches)
            return std::nullopt;
        return std::make_pair("RECORDED-" + id, "CHAIN");
    };
    hooks->supersede_older_leaves = [&p](const std::string& id, const std::string& pem) {
        p.superseded.emplace_back(id, pem);
        return !p.supersede_fails;
    };
    return hooks;
}

void enroll(GatewayResponseHarness& h, const std::string& id) {
    REQUIRE(h.auth_mgr.add_pending_agent(id, "h", "linux", "x86_64", "1").value());
    REQUIRE(h.auth_mgr.approve_pending_agent(id, "admin").value() == PendingTransitionOutcome::changed);
}

apb::RegisterRequest request(const std::string& id, const std::string& token = {},
                             const std::string& csr = {}) {
    auto req = make_plain_register(id);
    if (!token.empty())
        req.set_enrollment_token(token);
    if (!csr.empty())
        req.set_csr_pem(csr);
    return req;
}

// The signer the tests count calls to; a refusal must never reach it.
yuzu::server::detail::AgentServiceImpl::AgentCertSigner counting_signer(int& calls) {
    return [&calls](const std::string&, const std::string& id,
                    yuzu::server::CertIssuanceSource) -> std::optional<std::pair<std::string, std::string>> {
        ++calls;
        return std::make_pair("LEAF-" + id, "CHAIN");
    };
}

double reregistration_count(yuzu::MetricsRegistry& m, const std::string& path,
                            const std::string& outcome, const std::string& mode) {
    return m.counter("yuzu_register_reregistration_total",
                     {{"path", path}, {"outcome", outcome}, {"mode", mode}})
        .value();
}

bool has_audit(GatewayResponseHarness& h, const std::string& action, const std::string& target_id) {
    auto rows = h.audit->query({});
    REQUIRE(rows.has_value());
    for (const auto& ev : *rows)
        if (ev.action == action && ev.target_id == target_id)
            return true;
    return false;
}
} // namespace wp01

} // namespace

TEST_CASE("WP01 Register: a certificate-less re-registration of an id with a live leaf is refused "
          "BEFORE any session state is touched (F1, F5)",
          "[pg][agent_service][register][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::HookProbe probe;
    int signed_count = 0;
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(wp01::make_hooks(probe));
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    wp01::enroll(h, "victim-1");

    auto req = wp01::request("victim-1", {}, "ATTACKER-CSR");
    apb::RegisterResponse resp;
    const auto status = h.svc.Register(/*context=*/nullptr, &req, &resp);

    // A gRPC status, NOT accepted=false: accepted=false is a PERMANENT rejection to the agent
    // (agent.cpp returns from run()), a status keeps its retry loop alive.
    CHECK(status.error_code() == grpc::StatusCode::UNAUTHENTICATED);
    CHECK_FALSE(resp.accepted());
    CHECK(resp.reject_reason().empty());
    CHECK(resp.session_id().empty());
    CHECK(h.registry.agent_count() == 0); // the live session was never replaced
    CHECK(signed_count == 0);             // nothing was signed for the impostor
    CHECK(wp01::reregistration_count(h.metrics, "direct", "no_proof", "enforce") == 1.0);

    // The same request with the gate OFF is the pre-WP01 behaviour, the defect itself.
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Off);
    apb::RegisterResponse old_resp;
    REQUIRE(h.svc.Register(nullptr, &req, &old_resp).ok());
    CHECK(old_resp.accepted());
    CHECK(old_resp.issued_certificate() == "LEAF-victim-1");
}

TEST_CASE("WP01: a Register repeated with the same CSR after a lost answer gets its certificate again on both "
          "paths, opens no session and spends no token; every other CSR is still refused",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_cert_signer(wp01::counting_signer(signed_count));
    wp01::enroll(h, "lost-1");

    const auto call = [&](bool gateway, bool attests, const std::string& token, const std::string& csr,
                          apb::RegisterResponse& resp) {
        auto req = wp01::request("lost-1", token, csr);
        if (gateway) {
            req.set_gateway_attests_peer_cert(attests);
            return gw.ProxyRegister(nullptr, &req, &resp);
        }
        return h.svc.Register(nullptr, &req, &resp);
    };
    for (const bool gateway : {false, true}) {
        const char* path = gateway ? "gateway_proxy" : "direct";
        DYNAMIC_SECTION(path) {
            SECTION("the key of the recorded leaf: that certificate and nothing else") {
                probe.csr_matches = true;
                // A token that does not exist: it would be refused if anything tried to use it.
                apb::RegisterResponse resp;
                REQUIRE(call(gateway, true, std::string(64, 'a'), "CSR", resp).ok());
                CHECK(resp.accepted());
                CHECK(resp.issued_certificate() == "RECORDED-lost-1");
                CHECK(resp.issued_ca_chain() == "CHAIN");
                CHECK(signed_count == 0); // no second leaf
                // A copied CSR is worth nothing: no session id, and the live session is untouched.
                CHECK(resp.session_id().empty());
                CHECK(h.registry.agent_count() == 0);
                CHECK(probe.superseded.empty()); // nothing was replaced
                CHECK(wp01::reregistration_count(h.metrics, path, "certificate_resent", "enforce") == 1.0);
            }
            SECTION("audit mode answers the same: admitting would issue a second leaf") {
                probe.csr_matches = true;
                h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Audit);
                gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Audit);
                apb::RegisterResponse resp;
                REQUIRE(call(gateway, true, {}, "CSR", resp).ok());
                CHECK(resp.issued_certificate() == "RECORDED-lost-1");
                CHECK(resp.session_id().empty());
                CHECK(signed_count == 0);
                CHECK(wp01::reregistration_count(h.metrics, path, "certificate_resent", "audit") == 1.0);
            }
            SECTION("audit mode admits another key and a failed lookup as before, never with the recorded leaf") {
                h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Audit);
                gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Audit);
                for (const bool fails : {false, true}) {
                    probe.csr_lookup_fails = fails;
                    apb::RegisterResponse resp;
                    REQUIRE(call(gateway, true, {}, "CSR", resp).ok());
                    CHECK(resp.issued_certificate() == "LEAF-lost-1");
                    CHECK_FALSE(resp.session_id().empty());
                }
                CHECK(wp01::reregistration_count(h.metrics, path, "no_proof", "audit") == 1.0);
                CHECK(wp01::reregistration_count(h.metrics, path, "lookup_failed", "audit") == 1.0);
                CHECK(wp01::reregistration_count(h.metrics, path, "certificate_resent", "audit") == 0.0);
            }
            SECTION("a real single-use token sent with the CSR is still unused afterwards") {
                probe.csr_matches = true;
                const auto token = mint_enrollment_token(h.auth_mgr, "unspent", 1, std::chrono::hours(1));
                apb::RegisterResponse resp;
                REQUIRE(call(gateway, true, token, "CSR", resp).ok());
                CHECK(resp.issued_certificate() == "RECORDED-lost-1");
                probe.csr_matches = false; // the same token now does its own job
                apb::RegisterResponse again;
                REQUIRE(call(gateway, true, token, "OTHER-CSR", again).ok());
                CHECK(again.issued_certificate() == "LEAF-lost-1");
                CHECK_FALSE(again.session_id().empty());
            }
            SECTION("a failed lookup is a retryable store outage, not missing proof") {
                probe.csr_matches = true;
                for (const bool throws : {true, false}) {
                    probe.csr_throws = throws;
                    probe.csr_lookup_fails = !throws;
                    apb::RegisterResponse resp;
                    CHECK(call(gateway, true, std::string(64, 'a'), "CSR", resp).error_code() ==
                          grpc::StatusCode::UNAVAILABLE);
                    CHECK(resp.issued_certificate().empty());
                }
                CHECK(wp01::reregistration_count(h.metrics, path, "lookup_failed", "enforce") == 2.0);
            }
            SECTION("another key and a missing CSR are refused") {
                apb::RegisterResponse resp;
                CHECK(call(gateway, true, {}, "CSR", resp).error_code() ==
                      grpc::StatusCode::UNAUTHENTICATED);
                CHECK(probe.csr_calls == 1);
                probe.csr_matches = true;
                CHECK(call(gateway, true, {}, {}, resp).error_code() ==
                      grpc::StatusCode::UNAUTHENTICATED);
                CHECK(probe.csr_calls == 1); // no CSR: never asked
                CHECK(signed_count == 0);
                CHECK(h.registry.agent_count() == 0);
            }
            SECTION("a revoked identity is refused and the CSR is never looked at") {
                probe.csr_matches = true;
                probe.state = {.has_live = true, .has_revoked_unexpired = true};
                apb::RegisterResponse resp;
                CHECK(call(gateway, true, {}, "CSR", resp).error_code() ==
                      grpc::StatusCode::UNAUTHENTICATED);
                CHECK(probe.csr_calls == 0);
            }
        }
    }
    SECTION("a gateway listener that cannot witness certificates: refused, never looked at") {
        probe.csr_matches = true;
        apb::RegisterResponse resp;
        CHECK(call(true, false, {}, "CSR", resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK(probe.csr_calls == 0);
    }
}

TEST_CASE("WP01 ProxyRegister: no witnessed proof, a cert for another id, and a listener that "
          "cannot witness are all refused (F3, F22)",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    int signed_count = 0;
    gw.set_agent_identity_hooks(wp01::make_hooks(probe));
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_cert_signer([&](const std::string&, const std::string& id,
                                 yuzu::server::CertIssuanceSource)
                                 -> std::optional<std::pair<std::string, std::string>> {
        ++signed_count;
        return std::make_pair("LEAF-" + id, "CHAIN");
    });
    wp01::enroll(h, "victim-2");

    SECTION("witnessing listener, agent presented NO certificate") {
        auto req = wp01::request("victim-2", {}, "CSR");
        req.set_gateway_attests_peer_cert(true); // the gateway saw none: the PEM is empty
        apb::RegisterResponse resp;
        const auto st = gw.ProxyRegister(nullptr, &req, &resp);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK_FALSE(resp.accepted());
        CHECK(resp.reject_reason().empty());
        CHECK(wp01::reregistration_count(h.metrics, "gateway_proxy", "no_proof", "enforce") == 1.0);
    }
    SECTION("the witnessed certificate does not prove THIS id (another agent's leaf, a foreign CA)") {
        probe.witnessed_proves = false;
        auto req = wp01::request("victim-2", {}, "CSR");
        req.set_gateway_attests_peer_cert(true);
        req.set_gateway_attested_peer_cert_pem("OTHER-AGENT-LEAF");
        apb::RegisterResponse resp;
        const auto st = gw.ProxyRegister(nullptr, &req, &resp);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        REQUIRE(probe.witnessed_pems.size() == 1);
        CHECK(probe.witnessed_pems[0] == "OTHER-AGENT-LEAF"); // the witnessed PEM was what got checked
    }
    SECTION("a listener that cannot witness: no proof can exist, so it is refused in enforce") {
        auto req = wp01::request("victim-2", {}, "CSR"); // gateway_attests_peer_cert unset
        apb::RegisterResponse resp;
        const auto st = gw.ProxyRegister(nullptr, &req, &resp);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK(probe.witness_calls == 0);
        CHECK(wp01::reregistration_count(h.metrics, "gateway_proxy", "unattested_gateway",
                                         "enforce") == 1.0);
    }
    CHECK(h.registry.agent_count() == 0);
    CHECK(signed_count == 0);
}

TEST_CASE("WP01: re-registration presenting the current leaf succeeds on both paths, and a "
          "forced re-register streak is not locked out (#1894)",
          "[pg][agent_service][register][gateway][wp01][reregistration][issue1894]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    h.svc.override_cert_proof_for_test([](const std::string& id) { return id == "agent-ok"; });
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "agent-ok");

    // #1894: the agent re-registers on every NOT_FOUND/UNAUTHENTICATED heartbeat, presenting the
    // same leaf each time. Every one must be admitted; none may be answered accepted=false.
    for (int i = 0; i < 3; ++i) {
        auto req = wp01::request("agent-ok");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
    }
    // Renewal (current leaf + CSR) still reaches the signer.
    {
        auto req = wp01::request("agent-ok", {}, "RENEWAL-CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(resp.issued_certificate() == "LEAF-agent-ok");
        CHECK(signed_count == 1);
        CHECK(wp01::reregistration_count(h.metrics, "direct", "proven_by_leaf", "enforce") == 4.0);
    }
    // Gateway: the witnessed leaf proves the id.
    probe.witnessed_proves = true;
    auto req = wp01::request("agent-ok");
    req.set_gateway_attests_peer_cert(true);
    req.set_gateway_attested_peer_cert_pem("CURRENT-LEAF");
    apb::RegisterResponse resp;
    REQUIRE(gw.ProxyRegister(nullptr, &req, &resp).ok());
    CHECK(resp.accepted());
    CHECK(wp01::reregistration_count(h.metrics, "gateway_proxy", "proven_by_leaf", "enforce") == 1.0);
}

TEST_CASE("WP01: a fresh single-use enrollment token re-enrols an id with a live leaf, is audited, "
          "and supersedes the older leaf only after the new one is issued (D4)",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_cert_signer([&](const std::string&, const std::string& id,
                                 yuzu::server::CertIssuanceSource)
                                 -> std::optional<std::pair<std::string, std::string>> {
        ++signed_count;
        return std::make_pair("GW-LEAF-" + id, "CHAIN");
    });
    gw.set_audit_store(h.audit.get());
    wp01::enroll(h, "lost-key-1");
    wp01::enroll(h, "lost-key-2");
    wp01::enroll(h, "lost-key-3");
    wp01::enroll(h, "lost-key-4");

    SECTION("direct, single-use token") {
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request("lost-key-1", token, "NEW-CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(resp.issued_certificate() == "LEAF-lost-key-1");
        REQUIRE(probe.superseded.size() == 1);
        CHECK(probe.superseded[0].first == "lost-key-1");
        CHECK(probe.superseded[0].second == "LEAF-lost-key-1"); // the NEW leaf is what is kept
        CHECK(wp01::has_audit(h, "agent.reenrolled_with_token", "lost-key-1"));
        CHECK(wp01::reregistration_count(h.metrics, "direct", "via_token", "enforce") == 1.0);
        // The token is spent: replaying it for the same live-leaf id is refused, not accepted.
        apb::RegisterResponse again;
        const auto st = h.svc.Register(nullptr, &req, &again);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK_FALSE(again.accepted());
    }
    SECTION("direct, multi-use fleet token is NOT proof (D5)") {
        const auto token = mint_enrollment_token(h.auth_mgr, "fleet", 0, std::chrono::hours(1));
        auto req = wp01::request("lost-key-2", token, "NEW-CSR");
        apb::RegisterResponse resp;
        const auto st = h.svc.Register(nullptr, &req, &resp);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK_FALSE(resp.accepted());
        CHECK(signed_count == 0);
        CHECK(probe.superseded.empty());
        CHECK(h.registry.agent_count() == 0);
        CHECK(h.metrics.counter("yuzu_register_reenrol_token_refused_total",
                                {{"reason", "multi_use_token"}}).value() == 1.0);
        // The use is NOT burned: require_single_use is decided inside the store's guarded UPDATE.
        auto toks = h.auth_mgr.list_enrollment_tokens();
        REQUIRE(toks.has_value());
        for (const auto& t : *toks)
            CHECK(t.use_count == 0);
    }
    SECTION("direct, an unknown token is a status, never a permanent accepted=false") {
        auto req = wp01::request("lost-key-3", std::string(64, 'a'), "NEW-CSR");
        apb::RegisterResponse resp;
        const auto st = h.svc.Register(nullptr, &req, &resp);
        CHECK(st.error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK(resp.reject_reason().empty());
        CHECK(resp.enrollment_status().empty());
        CHECK(signed_count == 0);
    }
    SECTION("gateway, single-use token, supersedes after issuing") {
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request("lost-key-4", token, "NEW-CSR");
        req.set_gateway_attests_peer_cert(true); // saw no certificate
        apb::RegisterResponse resp;
        REQUIRE(gw.ProxyRegister(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(resp.issued_certificate() == "GW-LEAF-lost-key-4");
        REQUIRE(probe.superseded.size() == 1);
        CHECK(probe.superseded[0].second == "GW-LEAF-lost-key-4");
        CHECK(wp01::has_audit(h, "agent.reenrolled_with_token", "lost-key-4"));
    }
}

TEST_CASE("WP01: a revoked identity with no live leaf is refused, token or no token (D5)",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    probe.state = {.has_live = false, .has_revoked_unexpired = true};
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "revoked-1");

    const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
    for (const std::string& tok : {std::string{}, token}) {
        auto req = wp01::request("revoked-1", tok, "CSR");
        apb::RegisterResponse resp;
        CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        auto greq = req;
        greq.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse gresp;
        CHECK(gw.ProxyRegister(nullptr, &greq, &gresp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    }
    CHECK(signed_count == 0);
    CHECK(h.registry.agent_count() == 0);
    // The refusal came before the token block, so the token is still unspent.
    auto fresh = h.auth_mgr.list_enrollment_tokens();
    REQUIRE(fresh.has_value());
    for (const auto& t : *fresh)
        CHECK(t.use_count == 0);
}

TEST_CASE("WP01: the gate stays out of the way of first enrolment, expired leaves and installs "
          "with no CA of their own",
          "[pg][agent_service][register][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::HookProbe probe;
    int signed_count = 0;
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(wp01::make_hooks(probe));
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));

    SECTION("first enrolment with a token still succeeds and issues a leaf") {
        probe.state = {.has_live = false, .has_revoked_unexpired = false};
        const auto token = mint_enrollment_token(h.auth_mgr, "first", 0, std::chrono::hours(1));
        auto req = wp01::request("brand-new", token, "CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(resp.issued_certificate() == "LEAF-brand-new");
        CHECK(probe.lookups == 1); // UP-2: an absent row consults the gate too (no live leaf: proceeds)
    }
    SECTION("approved, no live leaf on record (expired / operator-CA / mid-enrolment): unchanged") {
        wp01::enroll(h, "expired-1");
        probe.state = {.has_live = false, .has_revoked_unexpired = false};
        auto req = wp01::request("expired-1", {}, "CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(wp01::reregistration_count(h.metrics, "direct", "no_leaf_on_record", "enforce") == 1.0);
    }
    SECTION("no hooks wired (no CA of our own): inert") {
        h.svc.set_agent_identity_hooks(nullptr);
        wp01::enroll(h, "operator-ca-1");
        auto req = wp01::request("operator-ca-1");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
    }
    SECTION("a listener that does not require client identity (plain TLS / --no-tls): inert") {
        h.svc.set_require_client_identity(false);
        wp01::enroll(h, "plain-1");
        auto req = wp01::request("plain-1");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(probe.lookups == 0);
    }
}

TEST_CASE("WP01: an unreadable ca_store is UNAVAILABLE in enforce, never 'no leaf' (fail closed)",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    probe.lookup_fails = true;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "down-1");

    auto req = wp01::request("down-1");
    apb::RegisterResponse resp;
    CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAVAILABLE);
    CHECK_FALSE(resp.accepted());
    auto greq = req;
    greq.set_gateway_attests_peer_cert(true);
    apb::RegisterResponse gresp;
    CHECK(gw.ProxyRegister(nullptr, &greq, &gresp).error_code() == grpc::StatusCode::UNAVAILABLE);
    CHECK(h.registry.agent_count() == 0);
}

TEST_CASE("WP01: the direct Register ignores the gateway-witnessed fields entirely (forgery)",
          "[pg][agent_service][register][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::HookProbe probe;
    probe.witnessed_proves = true; // would prove ANYTHING, if it were ever consulted
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(wp01::make_hooks(probe));
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "victim-9");

    auto req = wp01::request("victim-9");
    req.set_gateway_attests_peer_cert(true);                       // a direct agent CLAIMING an attestation
    req.set_gateway_attested_peer_cert_pem("VICTIM-LEAF-PEM");      // ...for the victim's certificate
    apb::RegisterResponse resp;
    CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(probe.witness_calls == 0);
    CHECK(h.registry.agent_count() == 0);
}

TEST_CASE("WP01: audit mode decides and counts exactly as enforce would, but admits as before; "
          "off mode does not even look (D3)",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    gw.set_agent_identity_hooks(hooks);
    wp01::enroll(h, "audit-1");

    // The compiled-in default is `audit`: never silently enforce.
    {
        auto req = wp01::request("audit-1");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(wp01::reregistration_count(h.metrics, "direct", "no_proof", "audit") == 1.0);
        auto greq = req;
        greq.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse gresp;
        REQUIRE(gw.ProxyRegister(nullptr, &greq, &gresp).ok());
        CHECK(gresp.accepted());
        CHECK(wp01::reregistration_count(h.metrics, "gateway_proxy", "no_proof", "audit") == 1.0);
    }
    // A store outage in audit mode is counted and admitted (audit never refuses).
    probe.lookup_fails = true;
    {
        auto req = wp01::request("audit-1");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(wp01::reregistration_count(h.metrics, "direct", "lookup_failed", "audit") == 1.0);
    }
    // Off: pre-WP01, no lookup at all.
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Off);
    const int before = probe.lookups;
    {
        auto req = wp01::request("audit-1");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(probe.lookups == before);
    }
}

TEST_CASE("WP01 UP-2: an id that still holds a live leaf is gated even when its pending row is gone",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe; // live leaf on record, NO pending_agents row exists for the id
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);

    SECTION("no token, no cert: refused on both paths, nothing signed, no row created") {
        auto req = wp01::request("orphan-1", {}, "CSR");
        apb::RegisterResponse resp;
        CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        auto greq = req;
        greq.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse gresp;
        CHECK(gw.ProxyRegister(nullptr, &greq, &gresp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK(signed_count == 0);
        CHECK(h.registry.agent_count() == 0);
        auto st = h.auth_mgr.get_pending_status("orphan-1");
        REQUIRE(st.has_value());
        CHECK_FALSE(st->has_value()); // the refusal did not queue or approve the id
    }
    SECTION("a multi-use token is refused and not burned") {
        const auto token = mint_enrollment_token(h.auth_mgr, "fleet", 0, std::chrono::hours(1));
        auto req = wp01::request("orphan-2", token, "CSR");
        apb::RegisterResponse resp;
        CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        auto toks = h.auth_mgr.list_enrollment_tokens();
        REQUIRE(toks.has_value());
        for (const auto& t : *toks)
            CHECK(t.use_count == 0);
        CHECK(signed_count == 0);
    }
    SECTION("a single-use token re-enrols it (audited, older leaf superseded)") {
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request("orphan-3", token, "CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(probe.superseded.size() == 1);
        CHECK(wp01::has_audit(h, "agent.reenrolled_with_token", "orphan-3"));
    }
    SECTION("a PENDING row (leftover, or created in audit mode) is gated too: a fleet token or "
            "auto-approve must not issue a second live leaf") {
        REQUIRE(h.auth_mgr.add_pending_agent("orphan-5", "h", "linux", "x86_64", "1").value());
        const auto token = mint_enrollment_token(h.auth_mgr, "fleet", 0, std::chrono::hours(1));
        auto req = wp01::request("orphan-5", token, "CSR");
        apb::RegisterResponse resp;
        CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        auto greq = req;
        greq.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse gresp;
        CHECK(gw.ProxyRegister(nullptr, &greq, &gresp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
        CHECK(signed_count == 0);
        auto toks = h.auth_mgr.list_enrollment_tokens();
        REQUIRE(toks.has_value());
        for (const auto& t : *toks)
            CHECK(t.use_count == 0);
        auto st = h.auth_mgr.get_pending_status("orphan-5");
        REQUIRE(st.has_value());
        REQUIRE(st->has_value());
        CHECK(**st == yuzu::server::auth::PendingStatus::pending); // never approved
    }
    SECTION("a pending row with NO live leaf is ordinary first enrolment and is not wedged") {
        probe.state = {.has_live = false, .has_revoked_unexpired = false};
        REQUIRE(h.auth_mgr.add_pending_agent("fresh-1", "h", "linux", "x86_64", "1").value());
        const auto token = mint_enrollment_token(h.auth_mgr, "first", 0, std::chrono::hours(1));
        auto req = wp01::request("fresh-1", token, "CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(signed_count == 1);
    }
    SECTION("audit mode: admitted as before, and the takeover is reconstructable from an audit row") {
        h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Audit);
        auto req = wp01::request("orphan-4");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(wp01::has_audit(h, "agent.reregistration_unproven", "orphan-4"));
    }
}

TEST_CASE("WP01: a refusal leaves an audit row, and a throwing witness callback is no proof",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    gw.set_audit_store(h.audit.get());
    wp01::HookProbe probe;
    probe.witness_throws = true;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "audited-1");

    auto req = wp01::request("audited-1");
    apb::RegisterResponse resp;
    CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(wp01::has_audit(h, "agent.reregistration_refused", "audited-1"));

    // The gateway's witness callback throws: treated as NO proof (refused), not a crash.
    auto greq = req;
    greq.set_gateway_attests_peer_cert(true);
    greq.set_gateway_attested_peer_cert_pem("PEM");
    apb::RegisterResponse gresp;
    CHECK(gw.ProxyRegister(nullptr, &greq, &gresp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    CHECK(probe.witness_calls == 1);

    // Off on the GATEWAY path: no lookup and the witness callback is not even consulted.
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Off);
    probe.witness_throws = false;
    const int lookups = probe.lookups, witness = probe.witness_calls;
    apb::RegisterResponse off_resp;
    REQUIRE(gw.ProxyRegister(nullptr, &greq, &off_resp).ok());
    CHECK(off_resp.accepted());
    CHECK(probe.lookups == lookups);
    CHECK(probe.witness_calls == witness);
}

TEST_CASE("WP01 CH-2b: agent id variants are distinct identities and never inherit an approved row",
          "[pg][agent_service][register][wp01][reregistration]") {
    // The enrollment lookup and the ca_store read are byte-exact: a variant of an enrolled id
    // (case, whitespace, unicode normalisation form) is a DIFFERENT id with no row, so it can never
    // be admitted as the victim. Pinned here against the real PG-backed pending_agents lookup.
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::enroll(h, "Victim-Agent");
    const std::vector<std::string> variants = {
        "victim-agent", "VICTIM-AGENT", "Victim-Agent ", " Victim-Agent", "Victim-Agent\t",
        "Victim\xE2\x80\x90" "Agent", // U+2010 hyphen lookalike
        "Victim-Agent\xE2\x80\x8B", // trailing zero-width space
        "Vict\xC3\xAFm-Agent"};       // i with diaeresis
    for (const auto& id : variants) {
        INFO("variant bytes: " << id);
        auto st = h.auth_mgr.get_pending_status(id);
        if (st.has_value())
            CHECK_FALSE(st->has_value()); // no row: not approved
        auto req = wp01::request(id);
        apb::RegisterResponse resp;
        (void)h.svc.Register(nullptr, &req, &resp);
        CHECK_FALSE(resp.accepted()); // never admitted as the enrolled id
    }
}

TEST_CASE("WP01 CH-7a: a live leaf beside an operator-revoked one refuses BEFORE the token is spent",
          "[pg][agent_service][register][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::HookProbe probe;
    probe.state = {.has_live = true, .has_revoked_unexpired = true};
    int signed_count = 0;
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(wp01::make_hooks(probe));
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    wp01::enroll(h, "wedge-1");
    const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
    auto req = wp01::request("wedge-1", token, "CSR");
    apb::RegisterResponse resp;
    CHECK(h.svc.Register(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);
    auto toks = h.auth_mgr.list_enrollment_tokens();
    REQUIRE(toks.has_value());
    for (const auto& t : *toks)
        CHECK(t.use_count == 0); // the single-use token is still spendable once an operator clears it
    CHECK(signed_count == 0);
}

TEST_CASE("WP01: the gateway path writes its own audit row (result, path, source address) and the "
          "shared sink tolerates a closed audit store",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    gw.set_audit_store(h.audit.get());
    wp01::HookProbe probe;
    auto hooks = wp01::make_hooks(probe);
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    wp01::enroll(h, "gw-audit-1");

    auto req = wp01::request("gw-audit-1");
    req.set_gateway_attests_peer_cert(true);
    req.set_gateway_observed_peer("203.0.113.9");
    apb::RegisterResponse resp;
    CHECK(gw.ProxyRegister(nullptr, &req, &resp).error_code() == grpc::StatusCode::UNAUTHENTICATED);

    auto rows = h.audit->query({});
    REQUIRE(rows.has_value());
    bool found = false;
    for (const auto& ev : *rows) {
        if (ev.action != "agent.reregistration_refused" || ev.target_id != "gw-audit-1")
            continue;
        found = true;
        CHECK(ev.result == "denied");
        CHECK(ev.principal == "agent:gw-audit-1");
        CHECK(ev.source_ip == "203.0.113.9"); // the agent's origin, not the gateway's address
        CHECK(ev.detail.find("path=gateway_proxy") != std::string::npos);
        CHECK(ev.detail.find("outcome=no_proof") != std::string::npos);
        CHECK(ev.detail.find("mode=enforce") != std::string::npos);
    }
    CHECK(found); // dropping the gateway audit sink goes RED here

    // A sink over a null store is a no-op, not a crash.
    const auto sink = yuzu::server::make_reregistration_audit_sink(
        nullptr, "direct", "x", "1.2.3.4", nullptr, nullptr, &h.metrics);
    sink("agent.reregistration_refused", "denied", "no_proof", "enforce", {});
}

TEST_CASE("WP01: a single-use token consumed without a leaf issued is COUNTED, per cause, on both paths",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    const auto no_leaf = [&](const char* reason) {
        return h.metrics.counter("yuzu_register_reenrol_token_no_leaf_total", {{"reason", reason}})
            .value();
    };
    int idn = 0;
    // Direct path needs a presented-certificate-less caller (token route); the gateway path a
    // witnessing listener that saw no certificate.
    const auto run = [&](bool via_gateway, const std::string& csr) {
        const std::string id = "noleaf-" + std::to_string(++idn);
        wp01::enroll(h, id);
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request(id, token, csr);
        apb::RegisterResponse resp;
        if (via_gateway) {
            req.set_gateway_attests_peer_cert(true);
            REQUIRE(gw.ProxyRegister(nullptr, &req, &resp).ok());
        } else {
            REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        }
        CHECK(resp.accepted());
        return resp;
    };
    // An ordinary re-registration (no live leaf, no token, no CSR) consumed no token: it counts nothing.
    {
        probe.state = {.has_live = false, .has_revoked_unexpired = false};
        const auto sum = [&] {
            return no_leaf("no_csr") + no_leaf("no_signer") + no_leaf("signer_failed") +
                   no_leaf("signer_threw");
        };
        const double before = sum();
        wp01::enroll(h, "plain-1");
        auto preq = wp01::request("plain-1");
        apb::RegisterResponse presp;
        REQUIRE(h.svc.Register(nullptr, &preq, &presp).ok());
        wp01::enroll(h, "plain-2");
        auto greq = wp01::request("plain-2");
        greq.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse gresp;
        REQUIRE(gw.ProxyRegister(nullptr, &greq, &gresp).ok());
        CHECK(sum() == before);
        probe.state = {.has_live = true, .has_revoked_unexpired = false};
    }
    for (const bool via_gateway : {false, true}) {
        INFO(std::string(via_gateway ? "gateway" : "direct"));
        const double base_no_csr = no_leaf("no_csr"), base_no_signer = no_leaf("no_signer"),
                     base_failed = no_leaf("signer_failed"), base_threw = no_leaf("signer_threw");
        const auto set_signer = [&](yuzu::server::detail::AgentServiceImpl::AgentCertSigner f) {
            h.svc.set_agent_cert_signer(f);
            gw.set_agent_cert_signer(f);
        };
        // no CSR (the agent still holds a certificate file it believes valid)
        set_signer([](const std::string&, const std::string& id, yuzu::server::CertIssuanceSource)
                       -> std::optional<std::pair<std::string, std::string>> {
            return std::make_pair("LEAF-" + id, "CHAIN");
        });
        auto r = run(via_gateway, "");
        CHECK(r.issued_certificate().empty());
        CHECK(no_leaf("no_csr") == base_no_csr + 1.0);
        // no signer wired
        set_signer(nullptr);
        r = run(via_gateway, "CSR");
        CHECK(no_leaf("no_signer") == base_no_signer + 1.0);
        // the signer answers nothing
        set_signer([](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
                       -> std::optional<std::pair<std::string, std::string>> { return std::nullopt; });
        r = run(via_gateway, "CSR");
        CHECK(no_leaf("signer_failed") == base_failed + 1.0);
        // the signer throws
        set_signer([](const std::string&, const std::string&, yuzu::server::CertIssuanceSource)
                       -> std::optional<std::pair<std::string, std::string>> {
            throw std::runtime_error("boom");
        });
        r = run(via_gateway, "CSR");
        CHECK(no_leaf("signer_threw") == base_threw + 1.0);
        // a leaf that IS issued counts nothing
        set_signer([](const std::string&, const std::string& id, yuzu::server::CertIssuanceSource)
                       -> std::optional<std::pair<std::string, std::string>> {
            return std::make_pair("LEAF-" + id, "CHAIN");
        });
        const double before = no_leaf("no_csr") + no_leaf("no_signer") + no_leaf("signer_failed") +
                              no_leaf("signer_threw");
        r = run(via_gateway, "CSR");
        CHECK_FALSE(r.issued_certificate().empty());
        CHECK(no_leaf("no_csr") + no_leaf("no_signer") + no_leaf("signer_failed") +
                  no_leaf("signer_threw") == before);
    }
}

TEST_CASE("WP01: a wired but CLOSED audit store drops the enrolment evidence LOUDLY on both paths (analytics "
          "agent.enrollment_audit_dropped), never silently",
          "[pg][agent_service][register][gateway][wp01][reregistration]") {
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    wp01::GatewayUpstreamServiceImpl gw{h.registry, h.bus, h.auth_mgr, h.auto_approve, &h.metrics};
    wp01::HookProbe probe;
    int signed_count = 0;
    auto hooks = wp01::make_hooks(probe);
    h.svc.set_require_client_identity(true);
    h.svc.set_agent_identity_hooks(hooks);
    h.svc.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    h.svc.set_agent_cert_signer(wp01::counting_signer(signed_count));
    gw.set_agent_identity_hooks(hooks);
    gw.set_reregistration_proof_mode(wp01::ReregistrationProofMode::Enforce);
    gw.set_agent_cert_signer(wp01::counting_signer(signed_count));
    // A store that never opened: a pool whose database is unreachable.
    PgPool dead_pool{{.conninfo = "host=127.0.0.1 port=1 dbname=none connect_timeout=1", .size = 1}};
    yuzu::server::AuditStore closed{dead_pool};
    REQUIRE_FALSE(closed.is_open());
    auto analytics = std::make_shared<yuzu::server::AnalyticsEventStore>(*h.audit_pool);
    REQUIRE(analytics->is_open());
    h.svc.set_audit_store(&closed);
    gw.set_audit_store(&closed);
    h.svc.set_analytics_store(analytics);
    gw.set_analytics_store(analytics);
    const auto dropped_for = [&](const std::string& id) {
        const auto ev = analytics->query_recent(50);
        REQUIRE(ev.has_value());
        for (const auto& e : *ev)
            if (e.event_type == "agent.enrollment_audit_dropped" && e.agent_id == id)
                return true;
        return false;
    };
    SECTION("direct") {
        wp01::enroll(h, "closed-1");
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request("closed-1", token, "CSR");
        apb::RegisterResponse resp;
        REQUIRE(h.svc.Register(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(dropped_for("closed-1"));
    }
    SECTION("gateway") {
        wp01::enroll(h, "closed-2");
        const auto token = mint_enrollment_token(h.auth_mgr, "recover", 1, std::chrono::hours(1));
        auto req = wp01::request("closed-2", token, "CSR");
        req.set_gateway_attests_peer_cert(true);
        apb::RegisterResponse resp;
        REQUIRE(gw.ProxyRegister(nullptr, &req, &resp).ok());
        CHECK(resp.accepted());
        CHECK(dropped_for("closed-2"));
    }
}

TEST_CASE("WP01: the summary chunks reach the audit log through the flush only, in order, and a "
          "deadline or a failing store keeps them queued",
          "[pg][agent_service][wp01][reregistration][audit]") {
    using yuzu::server::detail::UnprovenAuditBudget;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 4}};
    GatewayResponseHarness h(pool);
    auto& budget = yuzu::server::detail::reregistration_unproven_budget();
    while (budget.take_pending()) {
    }
    auto& skew = yuzu::server::detail::reregistration_audit_clock_skew_ms();
    skew += 7'000'000;
    const auto now = [] { return yuzu::server::detail::reregistration_audit_now_ms(); };
    // Window A admits 300 ids (they become "recent"); window B: ONE source names them all again, 50
    // get a row and 250 are dropped: two chunks (200 + 50 ids).
    for (int i = 0; i < 300; ++i)
        (void)budget.admit("fl-" + std::to_string(i), "seed-" + std::to_string(i / 40), now());
    skew += UnprovenAuditBudget::kWindowMs + 1;
    for (int i = 0; i < 300; ++i)
        (void)budget.admit("fl-" + std::to_string(i), "one-gateway", now());
    skew += UnprovenAuditBudget::kWindowMs + 1;
    while (budget.take_pending()) { // a stale window an earlier test left open closed at the first admit
    }
    // Window B closes at the next admit: that queues the chunks but writes NOTHING (never on a
    // request thread); only the flush writes.
    (void)budget.admit("tick", "x", now());
    CHECK(budget.pending_size() == 2);
    auto count_rows = [&] {
        auto rows = h.audit->query({});
        REQUIRE(rows.has_value());
        int n = 0;
        for (const auto& ev : *rows)
            if (ev.action == "agent.reregistration_unproven" &&
                ev.detail.find("outcome=aggregate") != std::string::npos)
                ++n;
        return n;
    };
    CHECK(count_rows() == 0);
    // A zero deadline writes nothing and keeps both chunks queued (never lost).
    yuzu::server::flush_reregistration_audit_summary(h.audit.get(), &h.metrics, false, /*deadline_ms=*/0);
    CHECK(count_rows() == 0);
    CHECK(budget.pending_size() == 2);
    // A closed store fails the first chunk (retried), nothing is written.
    PgPool dead_pool{{.conninfo = "host=127.0.0.1 port=1 dbname=none connect_timeout=1", .size = 1}};
    yuzu::server::AuditStore closed{dead_pool};
    yuzu::server::flush_reregistration_audit_summary(&closed, &h.metrics, false);
    CHECK(count_rows() == 0);
    CHECK(budget.pending_size() == 2);
    // The real flush writes both chunks, system principal, in drop order.
    yuzu::server::flush_reregistration_audit_summary(h.audit.get(), &h.metrics, false);
    CHECK(count_rows() == 2);
    CHECK(budget.pending_size() == 0);
    auto rows = h.audit->query({});
    REQUIRE(rows.has_value());
    int parts = 0;
    for (const auto& ev : *rows)
        if (ev.action == "agent.reregistration_unproven" &&
            ev.detail.find("outcome=aggregate") != std::string::npos) {
            CHECK(ev.principal == "system:reregistration-audit");
            CHECK(ev.target_id == "*");
            CHECK(ev.source_ip.empty());
            CHECK(ev.detail.find("sources=one-gateway:250") != std::string::npos);
            CHECK(ev.detail.find("part=") != std::string::npos);
            ++parts;
        }
    CHECK(parts == 2);
}

TEST_CASE("WP01: the flush wrapper counts an OPEN store whose write fails (write_failed), and a forced flush "
          "drops what is left with reason shutdown and counts the ids",
          "[pg][agent_service][wp01][reregistration][audit]") {
    using yuzu::server::detail::UnprovenAuditBudget;
    YUZU_REQUIRE_PG_DB_TPL(db, responsestore_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 1}};
    yuzu::server::AuditStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry metrics;
    auto& budget = yuzu::server::detail::reregistration_unproven_budget();
    auto& skew = yuzu::server::detail::reregistration_audit_clock_skew_ms();
    const auto now = [] { return yuzu::server::detail::reregistration_audit_now_ms(); };
    const auto queue_window = [&] { // 250 dropped ids from one source = two chunks (200 + 50)
        skew += UnprovenAuditBudget::kWindowMs + 1;
        for (int i = 0; i < 300; ++i)
            (void)budget.admit("wf-" + std::to_string(i), "seed-" + std::to_string(i / 40), now());
        skew += UnprovenAuditBudget::kWindowMs + 1;
        for (int i = 0; i < 300; ++i)
            (void)budget.admit("wf-" + std::to_string(i), "one-gateway", now());
        skew += UnprovenAuditBudget::kWindowMs + 1;
        (void)budget.poll_closed(now(), false);
    };
    const auto counter = [&](const char* name, const char* reason) {
        return reason ? metrics.counter(name, {{"reason", reason}}).value()
                      : metrics.counter(name).value();
    };
    skew += 8'000'000;
    while (budget.take_pending()) {
    }
    (void)budget.take_ids_truncated();
    queue_window();
    while (budget.pending_size() > 2) // drop any stale leftovers beyond the two fresh chunks
        (void)budget.take_pending();

    // The pool's only connection is held, so store.log() fails after its write timeout: an OPEN store
    // whose write fails.
    {
        auto lease = pool.acquire();
        REQUIRE(lease);
        const bool failed = yuzu::server::flush_reregistration_audit_summary(&store, &metrics, false);
        CHECK(failed);
        CHECK(counter("yuzu_register_reregistration_audit_write_failures_total", "write_failed") >= 1.0);
        CHECK(budget.pending_size() == 2); // the chunk was handed back, not lost
    }
    // Forced flush with no time to write: both chunks are dropped (reason shutdown), their ids counted.
    const double ids_before = counter("yuzu_register_reregistration_audit_ids_truncated_total", nullptr);
    (void)yuzu::server::flush_reregistration_audit_summary(&store, &metrics, /*force=*/true, /*deadline_ms=*/0);
    CHECK(budget.pending_size() == 0);
    CHECK(counter("yuzu_register_reregistration_audit_summary_dropped_total", "shutdown") == 2.0);
    CHECK(counter("yuzu_register_reregistration_audit_ids_truncated_total", nullptr) - ids_before == 250.0);
    // A forced flush WITH time writes them all and drops nothing.
    queue_window();
    const double shutdown_before = counter("yuzu_register_reregistration_audit_summary_dropped_total", "shutdown");
    CHECK_FALSE(yuzu::server::flush_reregistration_audit_summary(&store, &metrics, /*force=*/true));
    CHECK(budget.pending_size() == 0);
    CHECK(counter("yuzu_register_reregistration_audit_summary_dropped_total", "shutdown") == shutdown_before);
}
