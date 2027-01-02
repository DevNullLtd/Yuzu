// Protection report parser and ingest seam (ADR-0016): the trust boundary for the `protection`
// daily-sync source. The parser cases are pure: every report is a byte literal built here, nothing
// is read or waited on. The ingest cases run the seam over a real store (tag [pg]).

#include "agent.pb.h"
#include "pg/pg_exec.hpp"
#include "pg/pg_pool.hpp"
#include "protection_ingestion.hpp"
#include "protection_store.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include "../test_helpers.hpp"

#include <yuzu/metrics.hpp>

#include <libpq-fe.h>

#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace yuzu::server;

namespace {

constexpr char U = '\x1f';
constexpr char R = '\x1e';

// Joins fields with the unit separator and ends the record.
std::string rec(std::initializer_list<std::string_view> fields) {
    std::string out;
    bool first = true;
    for (const auto f : fields) {
        if (!first)
            out += U;
        out += f;
        first = false;
    }
    out += R;
    return out;
}

const std::string kCfg = rec({"cfg", "schema", "2"});
const std::string kNoServices = rec({"st", "service", "ok", "-"});
const std::string kEmptyReport = kCfg +
                                 rec({"st", "av_product", "unavailable", "agent:no_status_row"}) +
                                 rec({"st", "av_status", "disabled", "switched_off"}) +
                                 rec({"st", "encryption", "unsupported", "-"}) + kNoServices;

// The report agents/core's test pins byte for byte (tests/unit/test_sync_source_protection.cpp).
constexpr std::string_view kAgentPinned = "cfg\x1f"
                                          "schema\x1f"
                                          "2\x1e"
                                          "st\x1f"
                                          "av_product\x1f"
                                          "ok\x1f"
                                          "-\x1e"
                                          "av_product\x1f"
                                          "Acme Guard\x1f"
                                          "active\x1e"
                                          "av_product\x1f"
                                          "Zed AV\x1f"
                                          "inactive\x1e"
                                          "st\x1f"
                                          "av_status\x1f"
                                          "ok\x1f"
                                          "-\x1e"
                                          "av_status\x1f"
                                          "enabled\x1f"
                                          "2026-12-01\x1e"
                                          "st\x1f"
                                          "encryption\x1f"
                                          "constrained\x1f"
                                          "host:limited\x1e"
                                          "st\x1f"
                                          "service\x1f"
                                          "ok\x1f"
                                          "-\x1e"
                                          "service\x1f"
                                          "Spooler\x1f"
                                          "not_found\x1e"
                                          "service\x1f"
                                          "sshd\x1f"
                                          "running\x1e";

std::string refusal(std::string_view blob) {
    const auto r = parse_protection_blob(blob);
    return r ? std::string{"ACCEPTED"} : r.error();
}

// A full report whose four sections are all `ok`, with `rows` after each status record.
std::string ok_report(const std::string& products, const std::string& status,
                      const std::string& volumes, const std::string& services = "") {
    return kCfg + rec({"st", "av_product", "ok", "-"}) + products +
           rec({"st", "av_status", "ok", "-"}) + status + rec({"st", "encryption", "ok", "-"}) +
           volumes + rec({"st", "service", "ok", "-"}) + services;
}

} // namespace

TEST_CASE("protection ingest: the report the agent pins parses to its sections and rows",
          "[protection_ingest][parse]") {
    const auto r = parse_protection_blob(kAgentPinned);
    REQUIRE(r.has_value());
    CHECK(r->sections[0].level == "ok");
    CHECK(r->sections[0].reason.empty());
    REQUIRE(r->av_products.size() == 2);
    CHECK(r->av_products[0].name == "Acme Guard");
    CHECK(r->av_products[0].state == "active");
    CHECK(r->av_products[1].name == "Zed AV");
    CHECK(r->av_products[1].state == "inactive");
    REQUIRE(r->av_status.has_value());
    CHECK(r->av_status->realtime == "enabled");
    CHECK(r->av_status->definitions_date == "2026-12-01");
    CHECK(r->sections[2].level == "constrained");
    CHECK(r->sections[2].reason == "host:limited");
    CHECK(r->volumes.empty());
    CHECK(r->sections[3].level == "ok");
    REQUIRE(r->services.size() == 2);
    CHECK(r->services[0].name == "Spooler");
    CHECK(r->services[0].state == "not_found");
    CHECK(r->services[1].name == "sshd");
    CHECK(r->services[1].state == "running");
    // The hash is of the bytes as received.
    CHECK(protection_raw_hash(kAgentPinned).size() == 64);
    CHECK(protection_raw_hash(kAgentPinned) == protection_raw_hash(std::string{kAgentPinned}));
    CHECK(protection_raw_hash(kAgentPinned) != protection_raw_hash(kEmptyReport));
}

TEST_CASE("protection ingest: a status-only report parses with no rows", "[protection_ingest][parse]") {
    const auto r = parse_protection_blob(kEmptyReport);
    REQUIRE(r.has_value());
    CHECK(r->sections[0].level == "unavailable");
    CHECK(r->sections[0].reason == "agent:no_status_row");
    CHECK(r->sections[2].reason.empty()); // `-` is no reason
    CHECK(r->av_products.empty());
    CHECK_FALSE(r->av_status.has_value());
    CHECK(r->volumes.empty());
}

TEST_CASE("protection ingest: a blob is accepted at the cap and refused one byte past it",
          "[protection_ingest][parse]") {
    // The size check comes before any shape check, so the padded blob is refused for its shape
    // (not for its size) at the cap, and for its size one byte past it.
    std::string at = kEmptyReport;
    at.resize(kProtectionMaxBlobBytes, 'x');
    CHECK(refusal(at) != "blob_cap");
    CHECK(refusal(at + "x") == "blob_cap");
    CHECK(refusal(std::string(kProtectionMaxBlobBytes + 1, 'a')) == "blob_cap");
}

TEST_CASE("protection ingest: a missing, repeated or out-of-order status record is refused",
          "[protection_ingest][parse]") {
    const std::string a = rec({"st", "av_product", "unavailable", "-"});
    const std::string b = rec({"st", "av_status", "unavailable", "-"});
    const std::string c = rec({"st", "encryption", "unavailable", "-"}) + kNoServices;
    CHECK(refusal(kCfg + a + b + c) == "ACCEPTED");
    CHECK(refusal(kCfg + a + b + rec({"st", "encryption", "unavailable", "-"})) == "status_order");
    CHECK(refusal(kCfg + a + b) == "status_order");
    CHECK(refusal(kCfg) == "status_order");
    CHECK(refusal(kCfg + a + a + b + c) == "status_order");
    CHECK(refusal(kCfg + b + a + c) == "status_order");
    CHECK(refusal(kCfg + a + b + c + c) == "status_order");
    CHECK(refusal(a + b + c) == "bad_cfg");
    CHECK(refusal(rec({"cfg", "schema", "1"}) + a + b + c) == "bad_version");
    CHECK(refusal(rec({"cfg", "schema"}) + a + b + c) == "bad_cfg");
    CHECK(refusal(rec({"st", "av_product", "unavailable"}) + b + c) == "bad_cfg");
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable"}) + b + c) == "bad_status");
    CHECK(refusal("") == "bad_cfg");
}

TEST_CASE("protection ingest: an unknown level, or rows under a non-ok level, refuse the report",
          "[protection_ingest][parse]") {
    const std::string b = rec({"st", "av_status", "unavailable", "-"});
    const std::string c = rec({"st", "encryption", "unavailable", "-"}) + kNoServices;
    CHECK(refusal(kCfg + rec({"st", "av_product", "OK", "-"}) + b + c) == "bad_level");
    CHECK(refusal(kCfg + rec({"st", "av_product", "partial", "-"}) + b + c) == "bad_level");
    CHECK(refusal(kCfg + rec({"st", "av_product", "constrained", "-"}) +
                  rec({"av_product", "A", "active"}) + b + c) == "rows_under_non_ok");
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable", "-"}) + b +
                  rec({"st", "encryption", "unavailable", "-"}) +
                  rec({"encryption", "C:", "encrypted", "aes"}) + kNoServices) ==
          "rows_under_non_ok");
}

TEST_CASE("protection ingest: a reason outside the grammar refuses the whole report",
          "[protection_ingest][parse]") {
    const std::string b = rec({"st", "av_status", "unavailable", "-"});
    const std::string c = rec({"st", "encryption", "unavailable", "-"}) + kNoServices;
    const auto reason = GENERATE(as<std::string>{}, "a b", "a|b", "a\x01" "b", "a\nb", "",
                                 std::string(65, 'r'));
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable", reason}) + b + c) == "bad_reason");
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable", std::string(64, 'r')}) + b + c) ==
          "ACCEPTED");
}

TEST_CASE("protection ingest: volumes use the agent's grammar", "[protection_ingest][parse]") {
    const auto volumes = [](const std::string& id) {
        return ok_report("", "", rec({"encryption", id, "encrypted", "aes"}));
    };
    for (const auto& id : std::vector<std::string>{"C:", "sda3", "dm-0", "disk3s1", std::string(64, 'a')})
        CHECK(refusal(volumes(id)) == "ACCEPTED");
    for (const auto& id : std::vector<std::string>{"C:foo", "a:b", "..", ".", "/Volumes/x",
                                                         "my disk", "-x", "", std::string(65, 'a'),
                                                         "1:"})
        CHECK(refusal(volumes(id)) == "bad_row");
}

TEST_CASE("protection ingest: every state of the three vocabularies is accepted and no other",
          "[protection_ingest][parse]") {
    // The same lists as the agent's kProtectionProductStates, kProtectionRealtimeStates and
    // kProtectionEncryptionStates (agents/shared/protection_row_schema.hpp).
    for (const char* v : {"active", "snoozed", "inactive", "installed", "unknown"})
        CHECK(refusal(ok_report(rec({"av_product", "A", v}), "", "")) == "ACCEPTED");
    for (const char* v : {"enabled", "disabled", "unknown"})
        CHECK(refusal(ok_report("", rec({"av_status", v, "-"}), "")) == "ACCEPTED");
    for (const char* v :
         {"encrypted", "suspended", "encrypting", "decrypting", "not_encrypted", "unknown"})
        CHECK(refusal(ok_report("", "", rec({"encryption", "C:", v, "aes"}))) == "ACCEPTED");
    for (const char* v : {"enabled", "disabled", "running", ""})
        CHECK(refusal(ok_report(rec({"av_product", "A", v}), "", "")) == "bad_row");
    for (const char* v : {"on", "active", ""})
        CHECK(refusal(ok_report("", rec({"av_status", v, "-"}), "")) == "bad_row");
    for (const char* v : {"decrypted", "paused", "full", ""})
        CHECK(refusal(ok_report("", "", rec({"encryption", "C:", v, "aes"}))) == "bad_row");
}

TEST_CASE("protection ingest: a method is `-` or 1 to 32 bytes of [a-z0-9_]",
          "[protection_ingest][parse]") {
    const auto method = [](const std::string& m) {
        return ok_report("", "", rec({"encryption", "C:", "encrypted", m}));
    };
    for (const auto& m : std::vector<std::string>{"aes", "xts_aes_128", "aes_xts_plain64",
                                                  std::string(32, 'a')})
        CHECK(refusal(method(m)) == "ACCEPTED");
    for (const auto& m : std::vector<std::string>{"AES", "xts aes", "aes-xts", "--", "a.b", "a+b",
                                                  "", std::string(33, 'a')})
        CHECK(refusal(method(m)) == "bad_row");
    // `-` is the wire spelling of no method; the parsed row carries it empty.
    const auto none = parse_protection_blob(method("-"));
    REQUIRE(none.has_value());
    REQUIRE(none->volumes.size() == 1);
    CHECK(none->volumes[0].method.empty());
    const auto named = parse_protection_blob(method("aes"));
    REQUIRE(named.has_value());
    CHECK(named->volumes[0].method == "aes");
}

TEST_CASE("protection ingest: out-of-vocabulary, bad date and duplicate keys refuse the report",
          "[protection_ingest][parse]") {
    CHECK(refusal(ok_report(rec({"av_product", "A", "running"}), "", "")) == "bad_row");
    CHECK(refusal(ok_report("", rec({"av_status", "on", "-"}), "")) == "bad_row");
    CHECK(refusal(ok_report("", rec({"av_status", "enabled", "2026-02-31"}), "")) == "bad_row");
    CHECK(refusal(ok_report("", rec({"av_status", "enabled", "2026-12-01T10:00:00Z"}), "")) ==
          "bad_row");
    CHECK(refusal(ok_report("", "", rec({"encryption", "C:", "full", "aes"}))) == "bad_row");
    CHECK(refusal(ok_report("", "", rec({"encryption", "C:", "encrypted", ""}))) == "bad_row");
    CHECK(refusal(ok_report("", "", rec({"encryption", "C:", "encrypted", "aes", "x"}))) ==
          "bad_row");
    CHECK(refusal(ok_report(rec({"av_product", "A", "active"}) + rec({"av_product", "A", "inactive"}),
                            "", "")) == "duplicate_row");
    CHECK(refusal(ok_report("", rec({"av_status", "enabled", "-"}) + rec({"av_status", "disabled", "-"}),
                            "")) == "duplicate_row");
    CHECK(refusal(ok_report("", "", rec({"encryption", "C:", "encrypted", "aes"}) +
                                       rec({"encryption", "C:", "not_encrypted", "aes"}))) ==
          "duplicate_row");
    // A row of another section's kind, an unknown kind and an empty record in the middle.
    CHECK(refusal(ok_report(rec({"encryption", "C:", "encrypted", "aes"}), "", "")) == "bad_row");
    CHECK(refusal(ok_report(rec({"definition_version", "1"}), "", "")) == "bad_row");
    CHECK(refusal(kCfg + std::string(1, R) + rec({"st", "av_product", "unavailable", "-"})) ==
          "empty_record");
}

TEST_CASE("protection ingest: row caps hold at 16 and 64 and refuse one more",
          "[protection_ingest][parse]") {
    const auto products = [](int n) {
        std::string out;
        for (int i = 0; i < n; ++i)
            out += rec({"av_product", "P" + std::to_string(i), "active"});
        return ok_report(out, "", "");
    };
    const auto volumes = [](int n) {
        std::string out;
        for (int i = 0; i < n; ++i)
            out += rec({"encryption", "vol" + std::to_string(i), "encrypted", "aes"});
        return ok_report("", "", out);
    };
    CHECK(refusal(products(16)) == "ACCEPTED");
    CHECK(refusal(products(17)) == "row_cap");
    CHECK(refusal(volumes(64)) == "ACCEPTED");
    CHECK(refusal(volumes(65)) == "row_cap");
}

TEST_CASE("protection ingest: a product name is scrubbed to UTF-8 before the clamp",
          "[protection_ingest][parse]") {
    // 0xFF is not UTF-8: it becomes U+FFFD (three bytes) before the 128-byte cut.
    const std::string bad = std::string("Acme") + '\xff' + "Guard";
    const auto r = parse_protection_blob(ok_report(rec({"av_product", bad, "active"}), "", ""));
    REQUIRE(r.has_value());
    CHECK(r->av_products[0].name == "Acme\xEF\xBF\xBD" "Guard");
    // 50 invalid bytes grow to 150 bytes, so the clamp must see the grown field.
    const auto grown =
        parse_protection_blob(ok_report(rec({"av_product", std::string(50, '\xff'), "active"}), "", ""));
    REQUIRE(grown.has_value());
    CHECK(grown->av_products[0].name.size() <= kProtectionMaxNameBytes);
    CHECK(grown->av_products[0].name.size() % 3 == 0); // whole codepoints only
    // Exactly 128 bytes is kept whole; 129 is cut to 128.
    const auto at = parse_protection_blob(
        ok_report(rec({"av_product", std::string(128, 'n'), "active"}), "", ""));
    CHECK(at->av_products[0].name.size() == 128);
    const auto over = parse_protection_blob(
        ok_report(rec({"av_product", std::string(129, 'n'), "active"}), "", ""));
    CHECK(over->av_products[0].name.size() == 128);
}

TEST_CASE("protection ingest: a service row is a valid name and one of three states",
          "[protection_ingest][parse]") {
    const auto services = [](const std::string& rows) {
        return ok_report("", "", "", rows);
    };
    for (const char* v : {"running", "stopped", "not_found"})
        CHECK(refusal(services(rec({"service", "sshd", v}))) == "ACCEPTED");
    for (const char* v : {"active", "Running", ""})
        CHECK(refusal(services(rec({"service", "sshd", v}))) == "bad_row");
    CHECK(refusal(services(rec({"service", "sshd", "running", "x"}))) == "bad_row");
    // The agent's accept and refuse table (test_sync_source_protection.cpp).
    for (const auto& name : std::vector<std::string>{
             "sshd", "sshd.service", "getty@tty1", "com.example.agent", "SQL Server",
             "MSSQL$SQLEXPRESS", "a:b_c-d", std::string(96, 'n')}) {
        CAPTURE(name);
        CHECK(refusal(services(rec({"service", name, "running"}))) == "ACCEPTED");
    }
    for (const auto& name : std::vector<std::string>{
             "", std::string(97, 'n'), " sshd", "sshd ", "a|b", "a=b", "a\\b", "a/b", "a\nb",
             "a\x1f"
             "b",
             std::string("a\0b", 3), "caf\xc3\xa9"}) {
        CAPTURE(name);
        CHECK(refusal(services(rec({"service", name, "running"}))) == "bad_row");
    }
    CHECK(refusal(services(rec({"service", "a", "running"}) + rec({"service", "a", "stopped"}))) ==
          "duplicate_row");
    const auto rows = [&services](int n) {
        std::string out;
        for (int i = 0; i < n; ++i)
            out += rec({"service", "s" + std::to_string(i), "running"});
        return services(out);
    };
    CHECK(refusal(rows(16)) == "ACCEPTED");
    CHECK(refusal(rows(17)) == "row_cap");
}

// ── The ingest seam over a real store ────────────────────────────────────────

namespace {

namespace agentpb = yuzu::agent::v1;
namespace pg = yuzu::server::pg;
using yuzu::server::pg::PgPool;
using yuzu::server::ProtectionStore;

yuzu::test::PgTestTemplate ing_tpl{"protingest", [](const std::string& dsn) {
                                       PgPool pool{{.conninfo = dsn, .size = 1}};
                                       ProtectionStore store{pool};
                                       if (!store.is_open())
                                           throw std::runtime_error(
                                               "protingest template: store failed to migrate");
                                   }};

struct IngShared {
    yuzu::test::PostgresTestDb db{ing_tpl};
    std::optional<PgPool> pool;
    IngShared() {
        REQUIRE(db.available());
        pool.emplace(PgPool::Options{.conninfo = db.dsn(), .size = 4});
        REQUIRE(pool->valid());
        db.keep_until_run_end([this]() noexcept { pool.reset(); });
    }
};
IngShared& ing_shared() {
    static IngShared s;
    return s;
}

std::string scalar(PgPool& pool, const char* sql, std::vector<std::string> params = {}) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    auto res = pg::exec_params(lease.get(), sql, params);
    REQUIRE(res.status() == PGRES_TUPLES_OK);
    return PQntuples(res.get()) == 0 ? std::string{} : std::string{PQgetvalue(res.get(), 0, 0)};
}

void exec(PgPool& pool, const char* sql) {
    auto lease = pool.acquire();
    REQUIRE(lease);
    REQUIRE(pg::exec_params(lease.get(), sql, std::vector<std::string>{}).status() ==
            PGRES_COMMAND_OK);
}

#define ING_SHARED(store, pool)                                                                    \
    if (yuzu::test::pg_admin_dsn_env() == nullptr) {                                               \
        SKIP("YUZU_TEST_POSTGRES_DSN not set - Postgres test skipped");                            \
    }                                                                                              \
    exec(*ing_shared().pool, "TRUNCATE protection_store.agent_state CASCADE");                     \
    [[maybe_unused]] PgPool& pool = *ing_shared().pool;                                            \
    ProtectionStore store{pool};                                                                   \
    REQUIRE(store.is_open())

std::string valid_blob(const std::string& product = "Acme Guard") {
    return ok_report(rec({"av_product", product, "active"}),
                     rec({"av_status", "enabled", "2026-12-01"}),
                     rec({"encryption", "C:", "encrypted", "xts_aes_256"}));
}

agentpb::InventoryReport full_payload(const std::string& claim, const std::string& blob) {
    agentpb::InventoryReport r;
    (*r.mutable_content_hashes())["protection"] = claim;
    (*r.mutable_plugin_data())["protection"] = blob;
    return r;
}

agentpb::InventoryReport hash_only(const std::string& claim) {
    agentpb::InventoryReport r;
    (*r.mutable_content_hashes())["protection"] = claim;
    return r;
}

std::vector<std::string> need_full(const agentpb::InventoryAck& ack) {
    return {ack.need_full().begin(), ack.need_full().end()};
}

double outcome(yuzu::MetricsRegistry& m, const char* o) {
    return m.counter("yuzu_inventory_ingest_total", {{"source", "protection"}, {"outcome", o}})
        .value();
}

std::string stored_hash(PgPool& pool) {
    return scalar(pool, "SELECT content_hash FROM protection_store.agent_state "
                        "WHERE agent_id = 'a1'");
}

void back_date(PgPool& pool) {
    exec(pool, "UPDATE protection_store.agent_state SET last_seen = now() - interval '2 days'");
    exec(pool, "UPDATE protection_store.section_status "
               "SET confirmed_at = now() - interval '2 days'");
}

} // namespace

TEST_CASE("ingest_protection_report: a full report stores the raw-byte hash, never the claim",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    const std::string blob = valid_blob();
    agentpb::InventoryAck ack;
    ingest_protection_report(store, "a1", full_payload("bogus-claim", blob), ack, &m);
    CHECK(need_full(ack).empty());
    CHECK(stored_hash(pool) == protection_raw_hash(blob));
    CHECK(outcome(m, "stored") == 1);
    CHECK(scalar(pool, "SELECT name || '=' || state FROM protection_store.av_product") ==
          "Acme Guard=active");
}

TEST_CASE("ingest_protection_report: a hash-only report with the stored hash touches and keeps "
          "the rows",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    const std::string blob = valid_blob();
    const std::string hash = protection_raw_hash(blob);
    agentpb::InventoryAck first;
    ingest_protection_report(store, "a1", full_payload(hash, blob), first, &m);
    back_date(pool);

    agentpb::InventoryAck ack;
    ingest_protection_report(store, "a1", hash_only(hash), ack, &m);
    CHECK(need_full(ack).empty());
    CHECK(outcome(m, "touched") == 1);
    CHECK(scalar(pool, "SELECT last_seen > now() - interval '1 day' FROM "
                       "protection_store.agent_state") == "t");
    CHECK(scalar(pool, "SELECT min(confirmed_at) > now() - interval '1 day' FROM "
                       "protection_store.section_status") == "t");
    CHECK(scalar(pool, "SELECT count(*) FROM protection_store.av_product") == "1");
}

TEST_CASE("ingest_protection_report: a hash-only report that matches nothing asks for a full "
          "resend and moves no timestamp",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    const std::string blob = valid_blob();
    const std::string hash = protection_raw_hash(blob);

    SECTION("no stored record") {
        agentpb::InventoryAck ack;
        ingest_protection_report(store, "a1", hash_only(hash), ack, &m);
        CHECK(need_full(ack) == std::vector<std::string>{"protection"});
        CHECK(outcome(m, "need_full") == 1);
        CHECK(scalar(pool, "SELECT count(*) FROM protection_store.agent_state") == "0");
    }
    SECTION("a different hash, and a claim that is not a SHA-256") {
        agentpb::InventoryAck first;
        ingest_protection_report(store, "a1", full_payload(hash, blob), first, &m);
        back_date(pool);
        for (const std::string& claim : {protection_raw_hash("something else"), std::string("xyz"),
                                        std::string(64, 'A'), std::string()}) {
            agentpb::InventoryAck ack;
            ingest_protection_report(store, "a1", hash_only(claim), ack, &m);
            CHECK(need_full(ack) == std::vector<std::string>{"protection"});
        }
        CHECK(outcome(m, "need_full") == 4);
        CHECK(scalar(pool, "SELECT last_seen < now() - interval '1 day' FROM "
                           "protection_store.agent_state") == "t");
        CHECK(scalar(pool, "SELECT max(confirmed_at) < now() - interval '1 day' FROM "
                           "protection_store.section_status") == "t");
    }
}

TEST_CASE("ingest_protection_report: a changed report replaces, a refused one leaves the stored "
          "record and nacks",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    const std::string v1 = valid_blob("First");
    agentpb::InventoryAck a1;
    ingest_protection_report(store, "a1", full_payload("c", v1), a1, &m);
    const std::string v2 = valid_blob("Second");
    agentpb::InventoryAck a2;
    ingest_protection_report(store, "a1", full_payload("c", v2), a2, &m);
    CHECK(need_full(a2).empty());
    CHECK(stored_hash(pool) == protection_raw_hash(v2));
    CHECK(scalar(pool, "SELECT string_agg(name, ',') FROM protection_store.av_product") ==
          "Second");

    // Refused: a bad version, an over-cap blob, an out-of-vocabulary state.
    const std::string bad_version = rec({"cfg", "schema", "9"}) + kEmptyReport.substr(kCfg.size());
    const std::string bad_state = ok_report(rec({"av_product", "A", "running"}), "", "");
    const std::string oversize(kProtectionMaxBlobBytes + 1, 'x');
    for (const std::string& bad : {bad_version, bad_state, oversize}) {
        agentpb::InventoryAck ack;
        ingest_protection_report(store, "a1", full_payload("c", bad), ack, &m);
        CHECK(need_full(ack) == std::vector<std::string>{"protection"});
    }
    CHECK(outcome(m, "dropped") == 3);
    CHECK(stored_hash(pool) == protection_raw_hash(v2));
    CHECK(scalar(pool, "SELECT string_agg(name, ',') FROM protection_store.av_product") ==
          "Second");
}

TEST_CASE("ingest_protection_report: a report with too many sources is guarded",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    agentpb::InventoryReport r = full_payload("c", valid_blob());
    for (int i = 0; i < 65; ++i)
        (*r.mutable_content_hashes())["s" + std::to_string(i)] = "h";
    agentpb::InventoryAck ack;
    ingest_protection_report(store, "a1", r, ack, &m);
    CHECK(need_full(ack) == std::vector<std::string>{"protection"});
    CHECK(outcome(m, "rejected") == 1);
    CHECK(scalar(pool, "SELECT count(*) FROM protection_store.agent_state") == "0");
}

TEST_CASE("ingest_protection_report: nothing happens for another source or an empty agent id",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    yuzu::MetricsRegistry m;
    agentpb::InventoryReport other;
    (*other.mutable_content_hashes())["app_usage"] = "h";
    agentpb::InventoryAck ack;
    ingest_protection_report(store, "a1", other, ack, &m);
    ingest_protection_report(store, "", full_payload("c", valid_blob()), ack, &m);
    CHECK(need_full(ack).empty());
    CHECK(outcome(m, "stored") == 0);
}

TEST_CASE("ingest_protection_report: a degraded store is an error outcome and a nack",
          "[protection_ingest][pg]") {
    ING_SHARED(store, pool);
    PgPool dead{{.conninfo = "host=/nonexistent port=1 dbname=none connect_timeout=1", .size = 1}};
    ProtectionStore closed{dead};
    REQUIRE_FALSE(closed.is_open());
    yuzu::MetricsRegistry m;
    const std::string blob = valid_blob();
    agentpb::InventoryAck full_ack;
    ingest_protection_report(closed, "a1", full_payload("c", blob), full_ack, &m);
    agentpb::InventoryAck hash_ack;
    ingest_protection_report(closed, "a1", hash_only(protection_raw_hash(blob)), hash_ack, &m);
    CHECK(need_full(full_ack) == std::vector<std::string>{"protection"});
    CHECK(need_full(hash_ack) == std::vector<std::string>{"protection"});
    CHECK(outcome(m, "error") == 2);
}
