// The `os_support` ingest seam (ADR-0016): the trust boundary for the support-end date an operating
// system declares. The refusal cases run over a store that never opened, so a report that reached
// the store would count `error` instead of `dropped`; the storing case runs over a real store [pg].

#include "agent.pb.h"
#include "os_support_ingestion.hpp"
#include "pg/pg_pool.hpp"
#include "software_lifecycle_store.hpp"

#include <catch2/catch_test_macros.hpp>

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server;
using yuzu::server::pg::PgPool;
namespace agentpb = yuzu::agent::v1;

namespace {

// The report agents/core's test pins byte for byte (tests/unit/test_sync_source_os_support.cpp).
const std::string kAgentPinned = "v1\x1f" "fedora\x1f" "41\x1f" "2026-12-15\x1e";

yuzu::test::PgTestTemplate os_support_tpl{
    "ossupportingest", [](const std::string& dsn) {
        PgPool pool{{.conninfo = dsn, .size = 1}};
        SoftwareLifecycleStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("os_support template: store failed to migrate");
    }};

agentpb::InventoryReport report_of(const std::string& blob) {
    agentpb::InventoryReport r;
    (*r.mutable_content_hashes())["os_support"] = "claim";
    (*r.mutable_plugin_data())["os_support"] = blob;
    return r;
}

std::vector<std::string> need_full(const agentpb::InventoryAck& ack) {
    return {ack.need_full().begin(), ack.need_full().end()};
}

double outcome(yuzu::MetricsRegistry& m, const char* o) {
    return m.counter("yuzu_inventory_ingest_total", {{"source", "os_support"}, {"outcome", o}})
        .value();
}

} // namespace

#define OS_SUPPORT_CLOSED_STORE(store_var)                                                         \
    PgPool dead_pool{                                                                              \
        {.conninfo = "host=/nonexistent port=1 dbname=none connect_timeout=1", .size = 1}};         \
    SoftwareLifecycleStore store_var{dead_pool};                                                   \
    REQUIRE_FALSE(store_var.is_open())

TEST_CASE("ingest_os_support_report: the agent's report is stored for the reporting device",
          "[os_support_ingest][pg]") {
    YUZU_REQUIRE_PG_DB_TPL(db, os_support_tpl);
    PgPool pool{{.conninfo = db.dsn(), .size = 2}};
    SoftwareLifecycleStore store{pool};
    REQUIRE(store.is_open());
    yuzu::MetricsRegistry m;
    agentpb::InventoryAck ack;
    ingest_os_support_report(store, "a1", report_of(kAgentPinned), ack, &m);
    ingest_os_support_report(store, "a2", report_of(kAgentPinned), ack, &m);
    CHECK(need_full(ack).empty());
    CHECK(outcome(m, "stored") == 2);

    // The same report from two devices is two facts, one per device.
    const auto facts =
        store.declared_for({{"os:fedora", "41", "a1"}, {"os:fedora", "41", "a2"}});
    REQUIRE(facts.has_value());
    REQUIRE(facts->size() == 2);
    CHECK((*facts)[0].agent_id == "a1");
    CHECK((*facts)[1].agent_id == "a2");
    for (const auto& f : *facts) {
        CHECK(f.product_key == "os:fedora");
        CHECK(f.version == "41");
        CHECK(f.event == LifecycleEvent::end_of_support);
        CHECK(f.date == "2026-12-15");
        CHECK(f.last_seen > 0);
    }
}

TEST_CASE("ingest_os_support_report: a hash-only claim is answered need_full",
          "[os_support_ingest]") {
    OS_SUPPORT_CLOSED_STORE(store);
    yuzu::MetricsRegistry m;
    agentpb::InventoryReport claim;
    (*claim.mutable_content_hashes())["os_support"] = "claim";
    agentpb::InventoryAck ack;
    ingest_os_support_report(store, "a1", claim, ack, &m);
    CHECK(need_full(ack) == std::vector<std::string>{"os_support"});
    CHECK(outcome(m, "need_full") == 1);

    // No source, or no device: nothing happens.
    agentpb::InventoryAck quiet;
    ingest_os_support_report(store, "a1", agentpb::InventoryReport{}, quiet, &m);
    ingest_os_support_report(store, "", report_of(kAgentPinned), quiet, &m);
    CHECK(need_full(quiet).empty());
    CHECK(outcome(m, "error") == 0);
}

TEST_CASE("ingest_os_support_report: a malformed report is a terminal reject",
          "[os_support_ingest]") {
    OS_SUPPORT_CLOSED_STORE(store);
    const std::vector<std::string> bad{
        "v1\x1f" "fedora\x1f" "41\x1f" "2026-12-15\x1f" "x\x1e", // five fields
        "v1\x1f" "fedora\x1f" "2026-12-15\x1e",                  // three fields
        "v2\x1f" "fedora\x1f" "41\x1f" "2026-12-15\x1e",         // version tag
        "v1\x1f" "Fedora\x1f" "41\x1f" "2026-12-15\x1e",         // upper-case id
        "v1\x1f" "fedora\x1f" + std::string(33, '4') + "\x1f" "2026-12-15\x1e",
        "v1\x1f" "fedora\x1f" "41\x1f" "2026-02-30\x1e", // not a calendar date
        "v1\x1f" "fedora\x1f" "41\x1f" "2026-12-15",     // no record end
        ""};
    yuzu::MetricsRegistry m;
    agentpb::InventoryAck ack;
    for (const auto& blob : bad)
        ingest_os_support_report(store, "a1", report_of(blob), ack, &m);
    CHECK(need_full(ack).empty());
    CHECK(outcome(m, "dropped") == static_cast<double>(bad.size()));
    CHECK(outcome(m, "rejected") == 0);
    CHECK(outcome(m, "error") == 0); // none reached the store
}

TEST_CASE("ingest_os_support_report: a closed store is fail-soft", "[os_support_ingest]") {
    OS_SUPPORT_CLOSED_STORE(store);
    yuzu::MetricsRegistry m;
    agentpb::InventoryAck ack;
    CHECK_NOTHROW(ingest_os_support_report(store, "a1", report_of(kAgentPinned), ack, &m));
    CHECK(need_full(ack).empty());
    CHECK(outcome(m, "error") == 1);
}
