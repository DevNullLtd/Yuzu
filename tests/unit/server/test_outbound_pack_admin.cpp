/**
 * test_outbound_pack_admin.cpp -- the views of the stored packs (outbound_pack_admin.hpp): the
 * list and one version as JSON for REST and for MCP, the names and refusals of the read errors,
 * and the check that a stored version's definition rows are the pack's.
 *
 * It also covers the checks an import runs before anything is stored (check_pack_import), the
 * names, refusals and audit texts of an import, and `source_note`, the words that say where a
 * version came from.
 *
 * Pure: the stored versions are built here, so no database is needed. The cases that read them
 * from the store are in test_outbound_pack_store.cpp.
 *
 * What is pinned: the exact field set of each view for each audience; that the MCP view leaves out
 * the source reference, the recorder and each definition's path, and names them; that a stored
 * version whose rows differ from its pack in count, order, id, effect or class is Damaged, as is
 * one whose name, version, pack format or registry version is not the pack's; that the log of a
 * damaged version names its id and the part that differs, never a value; and that a pack the
 * parser refuses is shown as unreadable with the rows alone, not refused.
 *
 * Not reached: a pack parser that answers `Internal` (an allocation failure, or a digest that
 * cannot be worked out) makes pack_view answer StoreUnavailable. No input makes the parser do
 * that, and the view has no seam to make it, so no case covers it.
 */
#include "outbound_pack_admin.hpp"

#include "outbound_registry.hpp"
#include "sha256_hex.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdint>
#include <expected>
#include <functional>
#include <initializer_list>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using nlohmann::json;

namespace {

/// A pack of four definitions: a mutation with a variable in its path, a mutation keyed by the
/// wire key, a read with a variable in its path, and a read with no path.
std::string pack_text(const std::string& path_word = "records") {
    std::string text = R"json({
  "pack_format": 1, "registry_version": @REGISTRY@, "name": "full_api", "version": 7,
  "evidence": {"receiver_dedup": {"source": "recorded_test", "reference": "run 1",
      "note": "Replayed twice, one record."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "@WORD@", {"$var": "region"}],
    "variables": [
      {"name": "region", "type": "string", "data_class": "operational", "max_len": 32},
      {"name": "flag", "type": "boolean", "data_class": "operational"},
      {"name": "count", "type": "integer", "data_class": "operational", "min": -5, "max": 9},
      {"name": "title", "type": "string", "data_class": "personal", "max_len": 200}],
    "query": [{"name": "dry_run", "value": {"$var": "flag"}}],
    "headers": [{"name": "X-Tenant", "value": ["t-", {"$var": "count"}]}],
    "body_template": {"title": {"$var": "title"}},
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "credential", "same_key_diff": "returns_original",
                  "window_seconds": 3600}},
   {"id": "create_keyed", "effect": "mutation", "method": "put",
    "path_segments": ["api", {"$wire_key": true}],
    "body_template": {"ref": {"$wire_key": true}},
    "guarantee": {"class": "receiver_dedup", "carrier": "body_pointer", "body_pointer": "/ref",
                  "scope": "endpoint", "same_key_diff": "undocumented", "window_seconds": 1}},
   {"id": "get_record", "effect": "read", "method": "get",
    "path_segments": ["api", "records", {"$var": "id"}],
    "variables": [{"name": "id", "type": "string", "data_class": "operational", "max_len": 64}]},
   {"id": "ping", "effect": "read", "method": "get"}
  ]
})json";
    const auto put = [&](const std::string& key, const std::string& value) {
        const auto at = text.find(key);
        REQUIRE(at != std::string::npos);
        text.replace(at, key.size(), value);
    };
    put("@REGISTRY@", std::to_string(kOutboundRegistryVersion));
    put("@WORD@", path_word);
    return text;
}

std::vector<StoredDefinitionRow> rows_of_pack() {
    return {{"create_record", "mutation", "receiver_dedup"},
            {"create_keyed", "mutation", "receiver_dedup"},
            {"get_record", "read", ""},
            {"ping", "read", ""}};
}

StoredPackSummary summary(std::int64_t id, const std::string& source_ref = "ref-text",
                          const std::string& recorded_by = "") {
    return {id,
            recorded_by.empty() ? "shipped" : "imported",
            "full_api",
            7,
            1,
            kOutboundRegistryVersion,
            std::string(64, 'a'),
            1234,
            4,
            source_ref,
            recorded_by,
            "build-one",
            "2026-12-30T21:04:05Z"};
}

StoredPack stored(const std::string& content, std::vector<StoredDefinitionRow> rows,
                  const std::string& source_ref = "ref-text", const std::string& recorded_by = "") {
    return {summary(3, source_ref, recorded_by), std::move(rows), content};
}

std::set<std::string> keys_of(const json& object) {
    std::set<std::string> out;
    for (auto it = object.begin(); it != object.end(); ++it)
        out.insert(it.key());
    return out;
}

using Keys = std::set<std::string>;
const Keys kSummaryKeys{"id",
                        "source",
                        "name",
                        "version",
                        "pack_format",
                        "registry_version",
                        "digest",
                        "size_bytes",
                        "definition_count",
                        "recorded_build",
                        "recorded_at",
                        "source_note"};

Keys with(Keys base, std::initializer_list<const char*> more) {
    for (const char* key : more)
        base.insert(key);
    return base;
}

bool has(const std::string& haystack, std::string_view needle) {
    return haystack.find(needle) != std::string::npos;
}

/// Captures the default logger for its lifetime and puts the old one back, also when a check
/// throws.
struct LogCapture {
    std::ostringstream out;
    std::shared_ptr<spdlog::logger> previous;
    LogCapture() {
        auto sink = std::make_shared<spdlog::sinks::ostream_sink_mt>(out);
        auto logger = std::make_shared<spdlog::logger>("outbound_pack_admin_test", sink);
        logger->set_level(spdlog::level::trace);
        previous = spdlog::default_logger();
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(previous); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return out.str(); }
};

} // namespace

TEST_CASE("pack admin: every read error has a name and a refusal", "[outbound_pack_admin]") {
    // Catches: an error with no name, a refusal with the wrong status or the wrong blame, and a
    // retry hint on a refusal that retrying cannot change.
    struct Row {
        PackReadError error;
        std::string_view name;
        int status;
        bool caller_fault;
        bool retryable;
    };
    const Row rows[] = {{PackReadError::NotFound, "not_found", 404, true, false},
                        {PackReadError::Damaged, "damaged", 500, false, false},
                        {PackReadError::StoreUnavailable, "store_unavailable", 503, false, true}};
    std::set<std::string_view> messages;
    for (const auto& row : rows) {
        INFO(row.name);
        CHECK(pack_read_error_name(row.error) == row.name);
        const auto refusal = pack_read_refusal_of(row.error);
        CHECK(refusal.status == row.status);
        CHECK(refusal.caller_fault == row.caller_fault);
        CHECK(refusal.retryable == row.retryable);
        CHECK_FALSE(refusal.message.empty());
        messages.insert(refusal.message);
    }
    CHECK(messages.size() == 3);
    // A value outside the enumeration is not given another one's name.
    CHECK(pack_read_error_name(static_cast<PackReadError>(99)) == "unknown");
}

TEST_CASE("pack admin: the list view has the fields of its audience and says when it is cut",
          "[outbound_pack_admin]") {
    // Catches: a field of the wrong audience, a total that is the page, a truncated flag that is
    // wrong at the edge, and an empty list that is not a list.
    const StoredPackList two{{summary(2, "zzsentinel-ref", "zzsentinel-user"), summary(1)}, 5};
    const auto rest = pack_list_view(two, PackAudience::Rest);
    CHECK(keys_of(rest) == Keys{"packs", "total", "truncated"});
    CHECK(rest.at("total") == 5);
    CHECK(rest.at("truncated") == true);
    REQUIRE(rest.at("packs").size() == 2);
    CHECK(rest.at("packs")[0].at("id") == 2);
    CHECK(keys_of(rest.at("packs")[0]) == with(kSummaryKeys, {"source_ref", "recorded_by"}));
    CHECK(rest.at("packs")[0].at("source_ref") == "zzsentinel-ref");
    CHECK(rest.at("packs")[0].at("recorded_by") == "zzsentinel-user");
    CHECK(rest.at("packs")[0].at("digest") == std::string(64, 'a'));
    CHECK(rest.at("packs")[0].at("size_bytes") == 1234);
    CHECK(rest.at("packs")[0].at("recorded_at") == "2026-12-30T21:04:05Z");

    const auto mcp = pack_list_view(two, PackAudience::Mcp);
    CHECK(keys_of(mcp) == Keys{"packs", "total", "truncated", "omitted_fields"});
    CHECK(mcp.at("omitted_fields") == json::array({"recorded_by", "source_ref"}));
    CHECK(keys_of(mcp.at("packs")[0]) == kSummaryKeys);
    CHECK_FALSE(has(mcp.dump(), "sentinel"));

    SECTION("a list that holds every version is not cut") {
        const StoredPackList all{{summary(2), summary(1)}, 2};
        CHECK(pack_list_view(all, PackAudience::Rest).at("truncated") == false);
    }
    SECTION("an empty list is a list") {
        const StoredPackList none{{}, 0};
        const auto view = pack_list_view(none, PackAudience::Rest);
        CHECK(view.at("packs").is_array());
        CHECK(view.at("packs").empty());
        CHECK(view.at("total") == 0);
        CHECK(view.at("truncated") == false);
    }
}

TEST_CASE("pack admin: one version shows its definitions, and REST also shows the path",
          "[outbound_pack_admin]") {
    // Catches: a definition field read from the wrong place, a path that is not built from its
    // segments, and a fault that is not null for a pack that parses.
    const auto pack = stored(pack_text(), rows_of_pack());
    const auto view = pack_view(pack, PackAudience::Rest);
    REQUIRE(view.has_value());
    CHECK(keys_of(*view) ==
          with(kSummaryKeys, {"source_ref", "recorded_by", "readable", "fault", "definitions"}));
    CHECK(view->at("readable") == true);
    CHECK(view->at("fault").is_null());
    CHECK(view->at("id") == 3);
    CHECK(view->at("name") == "full_api");
    CHECK(view->at("version") == 7);
    REQUIRE(view->at("definitions").size() == 4);
    const auto& first = view->at("definitions")[0];
    CHECK(keys_of(first) == Keys{"id", "effect", "guarantee_class", "method", "variables", "path"});
    CHECK(first.at("id") == "create_record");
    CHECK(first.at("effect") == "mutation");
    CHECK(first.at("guarantee_class") == "receiver_dedup");
    CHECK(first.at("method") == "post");
    CHECK(first.at("path") == "/api/records/{region}");
    REQUIRE(first.at("variables").size() == 4);
    CHECK(first.at("variables")[0] ==
          json{{"name", "region"}, {"type", "string"}, {"data_class", "operational"}});
    CHECK(first.at("variables")[1] ==
          json{{"name", "flag"}, {"type", "boolean"}, {"data_class", "operational"}});
    CHECK(first.at("variables")[2] ==
          json{{"name", "count"}, {"type", "integer"}, {"data_class", "operational"}});
    CHECK(first.at("variables")[3] ==
          json{{"name", "title"}, {"type", "string"}, {"data_class", "personal"}});
    const auto& keyed = view->at("definitions")[1];
    CHECK(keyed.at("method") == "put");
    CHECK(keyed.at("path") == "/api/{$wire_key}");
    CHECK(keyed.at("variables").is_array());
    CHECK(keyed.at("variables").empty());
    const auto& read = view->at("definitions")[2];
    CHECK(read.at("effect") == "read");
    CHECK(read.at("guarantee_class") == "");
    CHECK(read.at("path") == "/api/records/{id}");
    const auto& ping = view->at("definitions")[3];
    CHECK(ping.at("method") == "get");
    CHECK(ping.at("path") == "");
}

TEST_CASE("pack admin: the MCP view leaves out what a person wrote and says so",
          "[outbound_pack_admin]") {
    // Catches: a path, a source reference or a recorder that reaches an MCP answer, and an
    // omission that is not named.
    const auto pack =
        stored(pack_text("zzsentinelpath"), rows_of_pack(), "zzsentinel-ref", "zzsentinel-user");
    const auto rest = pack_view(pack, PackAudience::Rest);
    const auto mcp = pack_view(pack, PackAudience::Mcp);
    REQUIRE(rest.has_value());
    REQUIRE(mcp.has_value());
    // The REST view has the text, so the MCP view's lack of it is the audience's doing.
    CHECK(has(rest->dump(), "zzsentinel-ref"));
    CHECK(has(rest->dump(), "zzsentinel-user"));
    CHECK(has(rest->dump(), "/api/zzsentinelpath/{region}"));
    CHECK_FALSE(has(mcp->dump(), "sentinel"));
    CHECK(keys_of(*mcp) ==
          with(kSummaryKeys, {"readable", "fault", "definitions", "omitted_fields"}));
    CHECK(mcp->at("omitted_fields") ==
          json::array({"definitions.path", "recorded_by", "source_ref"}));
    for (const auto& definition : mcp->at("definitions"))
        CHECK(keys_of(definition) ==
              Keys{"id", "effect", "guarantee_class", "method", "variables"});
    // Everything else is the same in both.
    auto rest_less = *rest;
    rest_less.erase("source_ref");
    rest_less.erase("recorded_by");
    for (auto& definition : rest_less["definitions"])
        definition.erase("path");
    auto mcp_less = *mcp;
    mcp_less.erase("omitted_fields");
    CHECK(rest_less == mcp_less);
}

TEST_CASE("pack admin: rows that are not the pack's are Damaged for either audience",
          "[outbound_pack_admin]") {
    // Catches: a view that shows the pack when the rows say otherwise, whatever the difference.
    const auto damaged = [](std::vector<StoredDefinitionRow> rows) {
        const auto pack = stored(pack_text(), std::move(rows));
        for (const auto audience : {PackAudience::Rest, PackAudience::Mcp}) {
            const auto view = pack_view(pack, audience);
            REQUIRE_FALSE(view.has_value());
            CHECK(view.error() == PackReadError::Damaged);
        }
    };
    CHECK(pack_view(stored(pack_text(), rows_of_pack()), PackAudience::Mcp).has_value());
    SECTION("the last row is missing") {
        auto rows = rows_of_pack();
        rows.pop_back();
        damaged(rows);
    }
    SECTION("the first row is missing") {
        auto rows = rows_of_pack();
        rows.erase(rows.begin());
        damaged(rows);
    }
    SECTION("there are no rows") {
        damaged({});
    }
    SECTION("there is a row more") {
        auto rows = rows_of_pack();
        rows.push_back({"extra", "read", ""});
        damaged(rows);
    }
    SECTION("two rows are in the other order") {
        auto rows = rows_of_pack();
        std::swap(rows[0], rows[1]);
        damaged(rows);
    }
    SECTION("a row has another id") {
        auto rows = rows_of_pack();
        rows[2].id = "get_other";
        damaged(rows);
    }
    SECTION("a row has another effect") {
        auto rows = rows_of_pack();
        rows[3].effect = "mutation";
        damaged(rows);
    }
    SECTION("a row has another class") {
        auto rows = rows_of_pack();
        rows[0].guarantee_class = "none";
        damaged(rows);
    }
    SECTION("a read has a class") {
        auto rows = rows_of_pack();
        rows[2].guarantee_class = "none";
        damaged(rows);
    }
}

TEST_CASE("pack admin: a name, version, pack format or registry version that is not the pack's "
          "is Damaged",
          "[outbound_pack_admin]") {
    // Catches: a view that shows a name, a version or a format the bytes do not have, which an
    // operator would copy.
    const auto damaged = [](const std::function<void(StoredPackSummary&)>& change) {
        auto pack = stored(pack_text(), rows_of_pack());
        change(pack.summary);
        for (const auto audience : {PackAudience::Rest, PackAudience::Mcp}) {
            const auto view = pack_view(pack, audience);
            REQUIRE_FALSE(view.has_value());
            CHECK(view.error() == PackReadError::Damaged);
        }
    };
    SECTION("another name") {
        damaged([](StoredPackSummary& s) { s.name = "other_api"; });
    }
    SECTION("another version") {
        damaged([](StoredPackSummary& s) { s.version = 8; });
    }
    SECTION("another pack format") {
        damaged([](StoredPackSummary& s) { s.pack_format = 7; });
    }
    SECTION("a pack format of 0") {
        damaged([](StoredPackSummary& s) { s.pack_format = 0; });
    }
    SECTION("another registry version") {
        damaged([](StoredPackSummary& s) { s.registry_version += 1; });
    }
}

TEST_CASE("pack admin: a damaged version is logged by its id and the part that differs, never a "
          "value",
          "[outbound_pack_admin]") {
    // Catches: damage that leaves no trace on REST, a log line that does not say which part
    // differs, and one that holds a stored or pack value.
    struct Row {
        std::string part;
        std::function<void(StoredPack&)> change;
    };
    const std::vector<Row> rows{{"name",
                                 [](StoredPack& p) {
                                     p.summary.name = "zzsentinel_other";
                                 }},
                                {"version",
                                 [](StoredPack& p) {
                                     p.summary.version = 8123456;
                                 }},
                                {"pack format",
                                 [](StoredPack& p) {
                                     p.summary.pack_format = 7123456;
                                 }},
                                {"registry version",
                                 [](StoredPack& p) {
                                     p.summary.registry_version += 8123456;
                                 }},
                                {"definition rows", [](StoredPack& p) {
                                     p.definitions[0].id = "zzsentinel_row";
                                 }}};
    for (const auto& row : rows) {
        INFO(row.part);
        auto pack = stored(pack_text(), rows_of_pack());
        row.change(pack);
        LogCapture log;
        REQUIRE_FALSE(pack_view(pack, PackAudience::Rest).has_value());
        const auto text = log.text();
        CHECK(has(text, "Outbound packs: pack 3: damaged, the " + row.part + " differs"));
        CHECK_FALSE(has(text, "sentinel"));
        CHECK_FALSE(has(text, "123456"));
        CHECK_FALSE(has(text, "full_api"));
    }
    // A sound version logs nothing.
    LogCapture quiet;
    REQUIRE(pack_view(stored(pack_text(), rows_of_pack()), PackAudience::Rest).has_value());
    CHECK(quiet.text().empty());
}

TEST_CASE("pack admin: a pack the parser refuses is shown as unreadable with its rows",
          "[outbound_pack_admin]") {
    // Catches: a stored version that cannot be opened because it cannot be read, a fault that
    // names no code, a fault that holds text of the pack, and rows that are compared with nothing.
    const std::vector<StoredDefinitionRow> rows{{"a", "read", ""}, {"b", "mutation", "none"}};
    const auto show = [&](const std::string& content, PackAudience audience) {
        const auto view = pack_view(stored(content, rows, "ref", "someone"), audience);
        REQUIRE(view.has_value());
        CHECK(view->at("readable") == false);
        REQUIRE(view->at("definitions").size() == 2);
        const auto& second = view->at("definitions")[1];
        CHECK(second.at("id") == "b");
        CHECK(second.at("effect") == "mutation");
        CHECK(second.at("guarantee_class") == "none");
        CHECK(second.at("method").is_null());
        CHECK(second.at("variables").is_null());
        if (audience == PackAudience::Rest)
            CHECK(second.at("path").is_null());
        else
            CHECK_FALSE(second.contains("path"));
        return *view;
    };
    SECTION("bytes that are not JSON") {
        const auto view = show("not json", PackAudience::Rest);
        CHECK(view.at("fault").at("code") == "json:malformed");
        CHECK(view.at("fault").at("where") == "");
        CHECK(keys_of(view.at("fault")) == Keys{"code", "where"});
    }
    SECTION("a registry version of another build") {
        auto text = pack_text();
        const auto at =
            text.find("\"registry_version\": " + std::to_string(kOutboundRegistryVersion));
        REQUIRE(at != std::string::npos);
        text.replace(at, 20 + std::to_string(kOutboundRegistryVersion).size(),
                     "\"registry_version\": 1");
        const auto view = show(text, PackAudience::Mcp);
        CHECK(view.at("fault").at("code") == "registry_version_too_old");
        CHECK(view.at("fault").at("where") == "registry_version");
    }
    SECTION("a definition that fails its checks") {
        const std::string text = std::string{R"json({"pack_format": 1, "registry_version": )json"} +
                                 std::to_string(kOutboundRegistryVersion) +
                                 R"json(, "name": "bad_api", "version": 1, "definitions":
            [{"id": "x", "effect": "mutation", "method": "post"}]})json";
        const auto view = show(text, PackAudience::Rest);
        CHECK(view.at("fault").at("code") == "definition:mutation_without_class");
    }
    SECTION("a key the format does not have, and a value that a person wrote") {
        const std::string text = std::string{R"json({"pack_format": 1, "registry_version": )json"} +
                                 std::to_string(kOutboundRegistryVersion) +
                                 R"json(, "zzsentinelkey": "zzsentinelvalue", "name": "bad_api",
            "version": 1, "definitions": [{"id": "ping", "effect": "read", "method": "get"}]})json";
        const auto view = show(text, PackAudience::Mcp);
        CHECK(view.at("fault").at("code") == "unknown_key");
        CHECK_FALSE(has(view.dump(), "sentinel"));
    }
}

namespace {

/// A pack of one read definition under `name`, which parses.
std::string custom_pack(const std::string& name = "custom_sample", int version = 3,
                        const std::string& extra_key = {}) {
    return std::string{R"json({"pack_format":1,"registry_version":)json"} +
           std::to_string(kOutboundRegistryVersion) + R"json(,)json" + extra_key +
           R"json("name":")json" + name + R"json(","version":)json" + std::to_string(version) +
           R"json(,"definitions":[{"id":"ping","effect":"read","method":"get",)json"
           R"json("path_segments":["records",{"$var":"item"}],"variables":[)json"
           R"json({"name":"item","type":"string","data_class":"operational","max_len":32}]}]})json";
}

std::string digest_of(const std::string& text) {
    const auto digest = yuzu::server::sha256_hex(text);
    REQUIRE(digest.has_value());
    return *digest;
}

using Checked = std::expected<CheckedPackImport, PackImportFault>;

Checked check(const std::string& body, const std::vector<std::string>& sha256,
              const std::vector<std::string>& origin) {
    return check_pack_import(body, sha256, origin);
}

/// The error of a check that must fail.
PackImportFault fault_of(const Checked& result) {
    REQUIRE_FALSE(result.has_value());
    return result.error();
}

PackImportError code_of(const std::string& body, const std::vector<std::string>& sha256,
                        const std::vector<std::string>& origin) {
    return fault_of(check(body, sha256, origin)).code;
}

/// `text` followed by newlines, so that it is `size` bytes.
std::string padded_to(std::string text, std::size_t size) {
    REQUIRE(text.size() <= size);
    text.append(size - text.size(), '\n');
    return text;
}

} // namespace

TEST_CASE("pack admin: source_note says where a version came from, for both audiences",
          "[outbound_pack_admin]") {
    // Catches: a note missing from a view or an audience, the two sources told apart by nothing,
    // and a note that calls an imported pack checked, verified, trusted, signed or safe.
    const auto shipped = summary(1);
    const auto imported = summary(2, "a change ticket", "someone");
    for (const auto audience : {PackAudience::Rest, PackAudience::Mcp}) {
        const auto list = pack_list_view(StoredPackList{{imported, shipped}, 2}, audience);
        CHECK(list.at("packs")[0].at("source") == "imported");
        CHECK(list.at("packs")[0].at("source_note") == "imported, not checked by Yuzu");
        CHECK(list.at("packs")[1].at("source") == "shipped");
        CHECK(list.at("packs")[1].at("source_note") == "shipped with this server's packs");
        const auto one = pack_view(stored(pack_text(), rows_of_pack(), "ref", "someone"), audience);
        REQUIRE(one.has_value());
        CHECK(one->at("source_note") == "imported, not checked by Yuzu");
        const auto other = pack_view(stored(pack_text(), rows_of_pack()), audience);
        REQUIRE(other.has_value());
        CHECK(other->at("source_note") == "shipped with this server's packs");
    }
    for (const char* word : {"verified", "trusted", "signed", "safe"}) {
        INFO(word);
        CHECK_FALSE(
            has(pack_list_view(StoredPackList{{imported}, 1}, PackAudience::Rest).dump(), word));
    }
}

TEST_CASE("pack admin: every import error has a name, a status, a blame and texts",
          "[outbound_pack_admin]") {
    // Catches: an error with no name or a repeated one, a wrong status, a caller's fault that is
    // blamed on the server or the reverse, a retry hint on a refusal that retrying cannot change,
    // and an error with no message.
    struct Row {
        PackImportError error;
        std::string_view name;
        int status;
        bool caller_fault;
        bool retryable;
    };
    const Row rows[] = {
        {PackImportError::TooLarge, "too_large", 413, true, false},
        {PackImportError::UnsupportedMediaType, "unsupported_media_type", 415, true, false},
        {PackImportError::BadDigestParameter, "invalid_sha256", 400, true, false},
        {PackImportError::BadOrigin, "invalid_origin", 400, true, false},
        {PackImportError::DigestMismatch, "digest_mismatch", 400, true, false},
        {PackImportError::InvalidPack, "invalid_pack", 400, true, false},
        {PackImportError::NameReserved, "name_reserved", 400, true, false},
        {PackImportError::VersionExists, "version_exists", 409, true, false},
        {PackImportError::PackLimit, "pack_limit", 409, true, false},
        {PackImportError::CheckFailed, "check_failed", 503, false, true},
        {PackImportError::Damaged, "damaged", 500, false, false},
        {PackImportError::StoreUnavailable, "store_unavailable", 503, false, true},
        {PackImportError::OutcomeUnknown, "outcome_unknown", 503, false, true}};
    std::set<std::string_view> names;
    std::set<std::string_view> messages;
    for (const auto& row : rows) {
        INFO(row.name);
        CHECK(pack_import_error_name(row.error) == row.name);
        const auto refusal = pack_import_refusal_of(row.error);
        CHECK(refusal.status == row.status);
        CHECK(refusal.caller_fault == row.caller_fault);
        CHECK(refusal.retryable == row.retryable);
        CHECK_FALSE(refusal.message.empty());
        CHECK_FALSE(
            has(std::string{refusal.message} + std::string{refusal.remediation}, "sentinel"));
        names.insert(row.name);
        messages.insert(refusal.message);
        if (refusal.retryable || row.error != PackImportError::Damaged)
            CHECK_FALSE(refusal.remediation.empty());
    }
    CHECK(names.size() == 13);
    CHECK(messages.size() == 13);
    CHECK(pack_import_error_name(static_cast<PackImportError>(99)) == "unknown");
    const auto said = [](std::string_view text, std::string_view needle) {
        return has(std::string{text}, needle);
    };
    // Every answer that stored nothing says so, and says what to do about an earlier request whose
    // answer was lost: one meaning, in one set of words.
    for (const auto error : {PackImportError::CheckFailed, PackImportError::StoreUnavailable}) {
        INFO(pack_import_error_name(error));
        const auto refusal = pack_import_refusal_of(error);
        CHECK(said(refusal.message, "this request stored nothing"));
        CHECK(said(refusal.message, kStoredNothingNote));
        CHECK(refusal.remediation == kSendSameFileAgain);
    }
    CHECK(said(kSendSameFileAgain, "earlier request with this file had no clear answer"));
    CHECK(said(kSendSameFileAgain, "send the same file again"));
    CHECK(said(pack_import_refusal_of(PackImportError::OutcomeUnknown).remediation,
               "send the same file again"));
    // What each caller's refusal tells the caller to do.
    CHECK(said(pack_import_refusal_of(PackImportError::TooLarge).remediation, "256 KiB"));
    CHECK(said(pack_import_refusal_of(PackImportError::TooLarge).remediation, "20,000"));
    CHECK(said(pack_import_refusal_of(PackImportError::NameReserved).remediation, "custom_"));
    CHECK_FALSE(said(pack_import_refusal_of(PackImportError::NameReserved).remediation, "allow"));
    CHECK_FALSE(
        said(pack_import_refusal_of(PackImportError::InvalidPack).remediation, "place named"));
    const auto limit = pack_import_refusal_of(PackImportError::PackLimit);
    CHECK(said(limit.message, "200"));
    CHECK(said(limit.remediation, "nothing in this server removes an imported version"));
    CHECK(said(limit.remediation, "raises the limit"));
    // The read error of the same name is the same word.
    CHECK(pack_import_error_name(PackImportError::Damaged) ==
          pack_read_error_name(PackReadError::Damaged));
}

TEST_CASE("pack admin: a sound file is accepted, with its bytes borrowed and its origin kept",
          "[outbound_pack_admin]") {
    // Catches: a file refused for the case of its digest, bytes copied or changed, and an origin
    // that is not the caller's.
    const auto body = custom_pack();
    const auto digest = digest_of(body);
    auto upper = digest;
    std::ranges::transform(upper, upper.begin(), [](char c) {
        return static_cast<char>(c >= 'a' && c <= 'f' ? c - 'a' + 'A' : c);
    });
    for (const auto& given : {digest, upper}) {
        INFO(given);
        const auto result = check(body, {given}, {"change 42, see the wiki"});
        REQUIRE(result.has_value());
        CHECK(result->pack.name() == "custom_sample");
        CHECK(result->pack.version() == 3);
        CHECK(result->bytes.data() == body.data());
        CHECK(result->bytes.size() == body.size());
        CHECK(result->origin == "change 42, see the wiki");
    }
    // An origin of exactly the longest length, and the printable ends of the range.
    CHECK(check(body, {digest}, {std::string(kMaxOriginBytes, 'o')}).has_value());
    CHECK(check(body, {digest}, {" ~"}).has_value());
}

TEST_CASE("pack admin: the size limit is exact and is the first check", "[outbound_pack_admin]") {
    // Catches: a limit off by one, and a size judged after the digest or the parser.
    const auto base = custom_pack();
    const auto exact = padded_to(base, kMaxImportBytes);
    const auto over = padded_to(base, kMaxImportBytes + 1);
    CHECK(check(exact, {digest_of(exact)}, {"o"}).has_value());
    CHECK(code_of(over, {digest_of(over)}, {"o"}) == PackImportError::TooLarge);
    // Everything else is also wrong, and the size still comes first.
    CHECK(code_of(over, {}, {}) == PackImportError::TooLarge);
    CHECK(code_of(std::string(kMaxImportBytes + 1, 'x'), {"nothex"},
                  {std::string{"o"}, std::string{"p"}}) == PackImportError::TooLarge);
}

TEST_CASE("pack admin: sha256 must be given once, as 64 hex digits, before the origin is read",
          "[outbound_pack_admin]") {
    // Catches: a missing, repeated, short, long or non-hex digest accepted, and a digest judged
    // after the origin or the body.
    const auto body = custom_pack();
    const auto digest = digest_of(body);
    const std::vector<std::vector<std::string>> bad{{},
                                                    {digest, digest},
                                                    {digest.substr(0, 63)},
                                                    {digest + "0"},
                                                    {"g" + digest.substr(1)},
                                                    {" " + digest.substr(1)},
                                                    {digest.substr(0, 63) + "\n"},
                                                    {""}};
    for (const auto& given : bad) {
        INFO(given.size());
        CHECK(code_of(body, given, {"o"}) == PackImportError::BadDigestParameter);
        // The origin is wrong too, and the body is not a pack: the digest form is still first.
        CHECK(code_of("not json", given, {}) == PackImportError::BadDigestParameter);
    }
}

TEST_CASE("pack admin: origin must be given once, as 1 to 200 printable ASCII bytes",
          "[outbound_pack_admin]") {
    // Catches: a missing, repeated, empty, long or non-printable origin accepted, a limit off by
    // one, and an origin judged after the digest.
    const auto body = custom_pack();
    const auto digest = digest_of(body);
    const std::vector<std::vector<std::string>> bad{{},
                                                    {std::string{"a"}, std::string{"b"}},
                                                    {""},
                                                    {std::string(kMaxOriginBytes + 1, 'o')},
                                                    {"tab\there"},
                                                    {"line\nbreak"},
                                                    {std::string{"nul\0byte", 8}},
                                                    {"del\x7f"},
                                                    {"caf\xc3\xa9"},
                                                    {"\x1f"}};
    for (const auto& given : bad) {
        INFO(given.size());
        // The digest is wrong too, and the origin is still first.
        CHECK(code_of(body, {digest}, given) == PackImportError::BadOrigin);
        CHECK(code_of(body, {std::string(64, '0')}, given) == PackImportError::BadOrigin);
    }
}

TEST_CASE("pack admin: a digest that is not the body's is refused with both, before the parser",
          "[outbound_pack_admin]") {
    // Catches: no comparison, a comparison of the wrong bytes, a caller's digest given back in its
    // own case, and a body parsed before its digest is known to be the one the caller meant.
    const auto body = custom_pack();
    const auto other = digest_of(custom_pack("custom_other"));
    auto upper = other;
    std::ranges::transform(upper, upper.begin(), [](char c) {
        return static_cast<char>(c >= 'a' && c <= 'f' ? c - 'a' + 'A' : c);
    });
    for (const auto& body_text : {body, std::string{"not json at all"}}) {
        const auto fault = fault_of(check(body_text, {upper}, {"o"}));
        CHECK(fault.code == PackImportError::DigestMismatch);
        CHECK(fault.stated_digest == other);
        CHECK(fault.actual_digest == digest_of(body_text));
        CHECK(fault.stored_digest.empty());
        CHECK(fault.pack_fault.empty());
        CHECK(fault.where.empty());
    }
    // One byte of the body differs from the file whose digest was given.
    auto edited = body;
    edited.back() = ' ';
    CHECK(code_of(edited, {digest_of(body)}, {"o"}) == PackImportError::DigestMismatch);
    // A file with CRLF line ends is not the file whose digest was given.
    CHECK(code_of(body + "\r\n", {digest_of(body)}, {"o"}) == PackImportError::DigestMismatch);
}

TEST_CASE("pack admin: a file the parser refuses says its code and place, never a value of it",
          "[outbound_pack_admin]") {
    // Catches: a refusal that names nothing, one that holds text of the file, and a parse that is
    // not reached when the digest matches.
    struct Row {
        std::string body;
        std::string code;
        std::string where;
    };
    const Row rows[] = {
        {"not json", "json:malformed", ""},
        {custom_pack("custom_sample", 3, R"("zzsentinelkey":"zzsentinelvalue",)"), "unknown_key",
         "zzsentinelkey"},
    };
    {
        const auto& row = rows[0];
        const auto fault = fault_of(check(row.body, {digest_of(row.body)}, {"o"}));
        CHECK(fault.code == PackImportError::InvalidPack);
        CHECK(fault.pack_fault == row.code);
        CHECK(fault.where == row.where);
    }
    {
        const auto body = rows[1].body;
        const auto fault = fault_of(check(body, {digest_of(body)}, {"o"}));
        CHECK(fault.code == PackImportError::InvalidPack);
        CHECK(fault.pack_fault == "unknown_key");
        CHECK_FALSE(has(fault.pack_fault + fault.where, "sentinel"));
        CHECK_FALSE(has(pack_import_refusal_detail(fault), "sentinel"));
    }
    // The same code as the stored-version view shows for bytes that do not parse.
    const auto view = pack_view(stored("not json", {{"a", "read", ""}}), PackAudience::Rest);
    REQUIRE(view.has_value());
    CHECK(view->at("fault").at("code") ==
          fault_of(check("not json", {digest_of("not json")}, {"o"})).pack_fault);
}

TEST_CASE("pack admin: an imported pack's name must start with custom_", "[outbound_pack_admin]") {
    // Catches: a name rule that is missing, that is a prefix test of another word, or that is
    // applied before the parser (a file that does not parse is InvalidPack, not NameReserved).
    for (const char* name :
         {"servicenow_table", "custom", "acustom_x", "customs_x", "x_custom_y"}) {
        INFO(name);
        const auto body = custom_pack(name);
        CHECK(code_of(body, {digest_of(body)}, {"o"}) == PackImportError::NameReserved);
    }
    const auto ok = custom_pack("custom_x");
    CHECK(check(ok, {digest_of(ok)}, {"o"}).has_value());
    // A file that does not parse is refused as a pack, whatever its name would have been.
    CHECK(code_of("not json", {digest_of("not json")}, {"o"}) == PackImportError::InvalidPack);
}

TEST_CASE("pack admin: the attempt and success texts carry the fields, and a caller's text is "
          "made log-safe",
          "[outbound_pack_admin]") {
    // Catches: a field missing or misnamed, a caller's origin that can forge another field, and a
    // success text that names the wrong version of an already stored file.
    const auto body = custom_pack("custom_sample", 3);
    const auto digest = digest_of(body);
    const auto checked = check(body, {digest}, {"a b=c,d"});
    REQUIRE(checked.has_value());
    const auto expected_fields = [&](const std::string& origin) {
        return "name=custom_sample version=3 digest=" + digest +
               " size=" + std::to_string(body.size()) +
               " registry_version=" + std::to_string(kOutboundRegistryVersion) +
               " definitions=1 origin=" + origin;
    };
    CHECK(pack_import_attempt_detail(*checked) == expected_fields("a_b_c_d"));

    PackImportResult result{summary(5, "a b=c,d", "someone"), false};
    result.summary.name = "custom_sample";
    result.summary.version = 3;
    result.summary.digest = digest;
    result.summary.size_bytes = static_cast<std::int64_t>(body.size());
    result.summary.definition_count = 1;
    CHECK(pack_import_success_detail(result) ==
          expected_fields("a_b_c_d") + " already_stored=false");
    result.already_stored = true;
    CHECK(pack_import_success_detail(result) ==
          expected_fields("a_b_c_d") + " already_stored=true");
    // The body's text is in neither.
    CHECK_FALSE(has(pack_import_attempt_detail(*checked), "records"));
    CHECK_FALSE(has(pack_import_success_detail(result), "records"));
}

TEST_CASE("pack admin: every refusal text names its reason, and only what it may",
          "[outbound_pack_admin]") {
    // Catches: a reason missing, a digest of a mismatch or a clash left out, the parser's place
    // that can forge a field, and an unknown outcome that does not say so.
    const auto detail = [](PackImportFault fault) {
        return pack_import_refusal_detail(fault);
    };
    CHECK(detail({PackImportError::TooLarge}) == "reason=too_large");
    CHECK(detail({PackImportError::UnsupportedMediaType}) == "reason=unsupported_media_type");
    CHECK(detail({PackImportError::BadDigestParameter}) == "reason=invalid_sha256");
    CHECK(detail({PackImportError::BadOrigin}) == "reason=invalid_origin");
    CHECK(detail({PackImportError::NameReserved}) == "reason=name_reserved");
    CHECK(detail({PackImportError::PackLimit}) == "reason=pack_limit");
    CHECK(detail({PackImportError::CheckFailed}) == "reason=check_failed outcome=nothing_stored");
    CHECK(detail({PackImportError::Damaged}) == "reason=damaged");
    CHECK(detail({PackImportError::StoreUnavailable}) ==
          "reason=store_unavailable outcome=nothing_stored");
    CHECK(detail({PackImportError::OutcomeUnknown}) == "reason=outcome_unknown outcome=unknown");
    CHECK(detail({PackImportError::DigestMismatch,
                  std::string(64, 'a'),
                  std::string(64, 'b'),
                  {},
                  {},
                  {}}) == "reason=digest_mismatch stated=" + std::string(64, 'a') +
                              " actual=" + std::string(64, 'b'));
    CHECK(detail({PackImportError::VersionExists, {}, {}, std::string(64, 'c'), {}, {}}) ==
          "reason=version_exists stored_digest=" + std::string(64, 'c'));
    CHECK(
        detail(
            {PackImportError::InvalidPack, {}, {}, {}, "definition:bad_id", "definitions[2].id"}) ==
        "reason=invalid_pack pack_fault=definition:bad_id where=definitions[2].id");
    CHECK(detail({PackImportError::InvalidPack, {}, {}, {}, "unknown_key", "a b=c"}) ==
          "reason=invalid_pack pack_fault=unknown_key where=a_b_c");
}

TEST_CASE("pack admin: the import view is the REST summary and says whether it was stored before",
          "[outbound_pack_admin]") {
    // Catches: an audience's fields dropped from the answer, and a flag that is not the result's.
    for (const bool before : {false, true}) {
        INFO(before);
        const PackImportResult result{summary(5, "ref-text", "someone"), before};
        const auto view = pack_import_view(result);
        CHECK(keys_of(view) == with(kSummaryKeys, {"source_ref", "recorded_by", "already_stored"}));
        CHECK(view.at("already_stored") == before);
        CHECK(view.at("recorded_by") == "someone");
        CHECK(view.at("source_note") == "imported, not checked by Yuzu");
    }
}
