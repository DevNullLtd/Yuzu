// Protection report parser (ADR-0016): the trust boundary for the `protection` daily-sync source.
// Pure: every report is a byte literal built here, nothing is read or waited on.

#include "protection_ingestion.hpp"

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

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

const std::string kCfg = rec({"cfg", "schema", "1"});
const std::string kEmptyReport = kCfg + rec({"st", "av_product", "unavailable", "agent:no_status_row"}) +
                                 rec({"st", "av_status", "disabled", "switched_off"}) +
                                 rec({"st", "encryption", "unsupported", "-"});

// The report agents/core's test pins byte for byte (tests/unit/test_sync_source_protection.cpp).
constexpr std::string_view kAgentPinned =
    "cfg\x1f" "schema\x1f" "1\x1e"
    "st\x1f" "av_product\x1f" "ok\x1f" "-\x1e"
    "av_product\x1f" "Acme Guard\x1f" "enabled\x1e"
    "av_product\x1f" "Zed AV\x1f" "disabled\x1e"
    "st\x1f" "av_status\x1f" "ok\x1f" "-\x1e"
    "av_status\x1f" "enabled\x1f" "2026-12-01\x1e"
    "st\x1f" "encryption\x1f" "constrained\x1f" "host:limited\x1e";

std::string refusal(std::string_view blob) {
    const auto r = parse_protection_blob(blob);
    return r ? std::string{"ACCEPTED"} : r.error();
}

// A full report whose three sections are all `ok`, with `rows` after each status record.
std::string ok_report(const std::string& products, const std::string& status,
                      const std::string& volumes) {
    return kCfg + rec({"st", "av_product", "ok", "-"}) + products +
           rec({"st", "av_status", "ok", "-"}) + status + rec({"st", "encryption", "ok", "-"}) +
           volumes;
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
    CHECK(r->av_products[0].state == "enabled");
    CHECK(r->av_products[1].name == "Zed AV");
    CHECK(r->av_products[1].state == "disabled");
    REQUIRE(r->av_status.has_value());
    CHECK(r->av_status->realtime == "enabled");
    CHECK(r->av_status->definitions_date == "2026-12-01");
    CHECK(r->sections[2].level == "constrained");
    CHECK(r->sections[2].reason == "host:limited");
    CHECK(r->volumes.empty());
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
    const std::string c = rec({"st", "encryption", "unavailable", "-"});
    CHECK(refusal(kCfg + a + b + c) == "ACCEPTED");
    CHECK(refusal(kCfg + a + b) == "status_order");
    CHECK(refusal(kCfg) == "status_order");
    CHECK(refusal(kCfg + a + a + b + c) == "status_order");
    CHECK(refusal(kCfg + b + a + c) == "status_order");
    CHECK(refusal(kCfg + a + b + c + c) == "status_order");
    CHECK(refusal(a + b + c) == "bad_cfg");
    CHECK(refusal(rec({"cfg", "schema", "2"}) + a + b + c) == "bad_version");
    CHECK(refusal(rec({"cfg", "schema"}) + a + b + c) == "bad_cfg");
    CHECK(refusal(rec({"st", "av_product", "unavailable"}) + b + c) == "bad_cfg");
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable"}) + b + c) == "bad_status");
    CHECK(refusal("") == "bad_cfg");
}

TEST_CASE("protection ingest: an unknown level, or rows under a non-ok level, refuse the report",
          "[protection_ingest][parse]") {
    const std::string b = rec({"st", "av_status", "unavailable", "-"});
    const std::string c = rec({"st", "encryption", "unavailable", "-"});
    CHECK(refusal(kCfg + rec({"st", "av_product", "OK", "-"}) + b + c) == "bad_level");
    CHECK(refusal(kCfg + rec({"st", "av_product", "partial", "-"}) + b + c) == "bad_level");
    CHECK(refusal(kCfg + rec({"st", "av_product", "constrained", "-"}) +
                  rec({"av_product", "A", "enabled"}) + b + c) == "rows_under_non_ok");
    CHECK(refusal(kCfg + rec({"st", "av_product", "unavailable", "-"}) + b + c +
                  rec({"encryption", "C:", "encrypted", "aes"})) == "rows_under_non_ok");
}

TEST_CASE("protection ingest: a reason outside the grammar refuses the whole report",
          "[protection_ingest][parse]") {
    const std::string b = rec({"st", "av_status", "unavailable", "-"});
    const std::string c = rec({"st", "encryption", "unavailable", "-"});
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
    CHECK(refusal(ok_report(rec({"av_product", "A", "enabled"}) + rec({"av_product", "A", "disabled"}),
                            "", "")) == "duplicate_row");
    CHECK(refusal(ok_report("", rec({"av_status", "enabled", "-"}) + rec({"av_status", "disabled", "-"}),
                            "")) == "duplicate_row");
    CHECK(refusal(ok_report("", "", rec({"encryption", "C:", "encrypted", "aes"}) +
                                       rec({"encryption", "C:", "decrypted", "aes"}))) ==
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
            out += rec({"av_product", "P" + std::to_string(i), "enabled"});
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
    const auto r = parse_protection_blob(ok_report(rec({"av_product", bad, "enabled"}), "", ""));
    REQUIRE(r.has_value());
    CHECK(r->av_products[0].name == "Acme\xEF\xBF\xBD" "Guard");
    // 50 invalid bytes grow to 150 bytes, so the clamp must see the grown field.
    const auto grown =
        parse_protection_blob(ok_report(rec({"av_product", std::string(50, '\xff'), "enabled"}), "", ""));
    REQUIRE(grown.has_value());
    CHECK(grown->av_products[0].name.size() <= kProtectionMaxNameBytes);
    CHECK(grown->av_products[0].name.size() % 3 == 0); // whole codepoints only
    // Exactly 128 bytes is kept whole; 129 is cut to 128.
    const auto at = parse_protection_blob(
        ok_report(rec({"av_product", std::string(128, 'n'), "enabled"}), "", ""));
    CHECK(at->av_products[0].name.size() == 128);
    const auto over = parse_protection_blob(
        ok_report(rec({"av_product", std::string(129, 'n'), "enabled"}), "", ""));
    CHECK(over->av_products[0].name.size() == 128);
}
