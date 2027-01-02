// Agent/server parity of the `protection` row schema: the agent's schema header
// (agents/shared/protection_row_schema.hpp, the plugins' and the collector's contract) against the
// server's hand-kept copy in protection_ingestion.{hpp,cpp}. A one-sided change makes the server
// refuse the whole report, so the device stops updating; every difference fails here. Pure: byte
// literals only, nothing is read or waited on.

#include "protection_ingestion.hpp"

#include <protection_row_schema.hpp>

#include <catch2/catch_test_macros.hpp>
#include <catch2/generators/catch_generators.hpp>

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace server = yuzu::server;
namespace shared = yuzu::shared;

// ── constants ───────────────────────────────────────────────────────────────

static_assert(server::kProtectionSchemaVersion == shared::kProtectionSchemaVersion);
static_assert(server::kProtectionMaxBlobBytes == shared::kProtectionMaxBlobBytes);
static_assert(server::kProtectionMaxAvProducts == shared::kProtectionMaxAvProducts);
static_assert(server::kProtectionMaxVolumes == shared::kProtectionMaxVolumes);
static_assert(server::kProtectionMaxNameBytes == shared::kProtectionMaxNameBytes);
static_assert(server::kProtectionMaxVolumeBytes == shared::kProtectionMaxVolumeBytes);
static_assert(server::kProtectionMaxMethodBytes == shared::kProtectionMaxMethodBytes);
static_assert(server::kProtectionMaxReasonBytes == shared::kProtectionMaxReasonBytes);
static_assert(std::ranges::equal(server::kProtectionSectionNames, shared::kProtectionSections));
static_assert(server::collection_settings::kMaxWatchedServices ==
              shared::kProtectionMaxWatchedServices);
static_assert(server::collection_settings::kMaxServiceNameBytes ==
              shared::kProtectionMaxServiceNameBytes);

namespace {

constexpr char U = '\x1f';
constexpr char R = '\x1e';

// One field of a report: `st` records for all three sections, with `rows` of the section under
// test between its status record and the next.
std::string blob(std::size_t section, const std::vector<std::string>& rows,
                 const std::string& level = "ok", const std::string& reason = "-") {
    std::string out = std::string("cfg") + U + "schema" + U +
                      std::to_string(shared::kProtectionSchemaVersion) + R;
    for (std::size_t i = 0; i < shared::kProtectionSections.size(); ++i) {
        out += std::string("st") + U + std::string(shared::kProtectionSections[i]) + U +
               (i == section ? level : "ok") + U + (i == section ? reason : "-") + R;
        if (i == section)
            for (const auto& row : rows)
                out += row + R;
    }
    return out;
}

std::string row(std::string_view kind, std::initializer_list<std::string> fields) {
    std::string out(kind);
    for (const auto& f : fields)
        out += U + f;
    return out;
}

bool server_accepts(std::size_t section, const std::vector<std::string>& rows,
                    const std::string& level = "ok", const std::string& reason = "-") {
    return server::parse_protection_blob(blob(section, rows, level, reason)).has_value();
}

} // namespace

TEST_CASE("protection parity: volume ids are judged alike", "[protection_ingest][parity]") {
    const auto id = GENERATE(as<std::string>{}, "C:", "z:", "1:", "sda3", "dm-0", "disk3s1", ".a", "a.b_c-d",
                             "/Volumes/x", "C:\\", "\\\\?\\Volume{1}\\", "my disk", "-x", "", "a/b",
                             "C:foo", std::string(64, 'a'), std::string(65, 'a'));
    CAPTURE(id);
    CHECK(server_accepts(2, {row("encryption", {id, "encrypted", "-"})}) ==
          shared::protection_volume_id_ok(id));
}

TEST_CASE("protection parity: watched names are judged alike", "[protection_ingest][parity]") {
    const auto name = GENERATE(as<std::string>{}, "sshd", "Print Spooler", "a.b_c@d:e$f-g", " a",
                               "a ", "a|b", "a=b", "a/b", "a\\b", "", "caf\xc3\xa9",
                               std::string(96, 'a'), std::string(97, 'a'));
    CAPTURE(name);
    CHECK(server::collection_settings::service_name_ok(name) ==
          shared::protection_service_name_ok(name));
}

TEST_CASE("protection parity: methods are judged alike", "[protection_ingest][parity]") {
    const auto method = GENERATE(as<std::string>{}, "-", "xts_aes_128", "aes_xts_plain64", "AES", "a b",
                                 "a-b", "", std::string(32, 'a'), std::string(33, 'a'));
    CAPTURE(method);
    CHECK(server_accepts(2, {row("encryption", {"C:", "encrypted", method})}) ==
          shared::protection_method_ok(method));
}

TEST_CASE("protection parity: reasons are judged alike", "[protection_ingest][parity]") {
    const auto reason = GENERATE(as<std::string>{}, "-", "wmi:denied", "agent:rows_dropped=3", "a,b", "a b",
                                 "a|b", "a/b", "", std::string(64, 'a'), std::string(65, 'a'));
    CAPTURE(reason);
    CHECK(server_accepts(0, {}, "constrained", reason) == shared::protection_reason_ok(reason));
}

TEST_CASE("protection parity: dates are judged alike", "[protection_ingest][parity]") {
    const auto date = GENERATE(as<std::string>{}, "2026-09-06", "1970-01-01", "1969-12-31", "2026-02-29",
                               "2024-02-29", "2026-13-01", "2026-00-10", "2026-09-6", "26-09-06",
                               "2026-09-06T01:00:00Z", "+026-09-06", "2026/09/06", "");
    CAPTURE(date);
    CHECK(server_accepts(1, {row("av_status", {"enabled", date})}) ==
          (shared::protection_date_ok(date)));
    CHECK(server_accepts(1, {row("av_status", {"enabled", "-"})}));
}

TEST_CASE("protection parity: every vocabulary word is accepted in its own field and in no other",
          "[protection_ingest][parity]") {
    std::vector<std::string> words;
    for (const auto set : {std::vector<std::string_view>(shared::kProtectionProductStates.begin(),
                                                         shared::kProtectionProductStates.end()),
                           std::vector<std::string_view>(shared::kProtectionRealtimeStates.begin(),
                                                         shared::kProtectionRealtimeStates.end()),
                           std::vector<std::string_view>(shared::kProtectionEncryptionStates.begin(),
                                                         shared::kProtectionEncryptionStates.end()),
                           std::vector<std::string_view>(shared::kProtectionLevels.begin(),
                                                         shared::kProtectionLevels.end())})
        for (const auto w : set)
            words.emplace_back(w);
    words.push_back("running");
    words.push_back("Active");
    for (const auto& w : words) {
        CAPTURE(w);
        CHECK(server_accepts(0, {row("av_product", {"P", w})}) ==
              shared::protection_in(shared::kProtectionProductStates, w));
        CHECK(server_accepts(1, {row("av_status", {w, "-"})}) ==
              shared::protection_in(shared::kProtectionRealtimeStates, w));
        CHECK(server_accepts(2, {row("encryption", {"C:", w, "-"})}) ==
              shared::protection_in(shared::kProtectionEncryptionStates, w));
        CHECK(server_accepts(0, {}, w, "-") == shared::protection_in(shared::kProtectionLevels, w));
    }
}

TEST_CASE("protection parity: the row caps hold at the cap and refuse one past it",
          "[protection_ingest][parity]") {
    const auto products = [](std::size_t n) {
        std::vector<std::string> rows;
        for (std::size_t i = 0; i < n; ++i)
            rows.push_back(row("av_product", {"p" + std::to_string(i), "active"}));
        return rows;
    };
    const auto volumes = [](std::size_t n) {
        std::vector<std::string> rows;
        for (std::size_t i = 0; i < n; ++i)
            rows.push_back(row("encryption", {"v" + std::to_string(i), "encrypted", "-"}));
        return rows;
    };
    CHECK(server_accepts(0, products(shared::kProtectionMaxAvProducts)));
    CHECK_FALSE(server_accepts(0, products(shared::kProtectionMaxAvProducts + 1)));
    CHECK(server_accepts(2, volumes(shared::kProtectionMaxVolumes)));
    CHECK_FALSE(server_accepts(2, volumes(shared::kProtectionMaxVolumes + 1)));
    CHECK(server_accepts(1, {row("av_status", {"enabled", "-"})}));
    CHECK_FALSE(server_accepts(
        1, {row("av_status", {"enabled", "-"}), row("av_status", {"disabled", "-"})}));
}

TEST_CASE("protection parity: a name is cut at the byte bound and never refused for length",
          "[protection_ingest][parity]") {
    const std::string at(shared::kProtectionMaxNameBytes, 'n');
    const auto exact = server::parse_protection_blob(blob(0, {row("av_product", {at, "active"})}));
    REQUIRE(exact.has_value());
    CHECK(exact->av_products.at(0).name == at);
    const auto over = server::parse_protection_blob(blob(0, {row("av_product", {at + "x", "active"})}));
    REQUIRE(over.has_value());
    CHECK(over->av_products.at(0).name == at);
    // Two names equal after the cut are one product, which the server refuses as a duplicate.
    CHECK_FALSE(server_accepts(0, {row("av_product", {at + "1", "active"}),
                                   row("av_product", {at + "2", "active"})}));
}
