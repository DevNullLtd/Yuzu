/**
 * test_outbound_pack_admin.cpp -- the views of the stored packs (outbound_pack_admin.hpp): the
 * list and one version as JSON for REST and for MCP, the names and refusals of the read errors,
 * and the check that a stored version's definition rows are the pack's.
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

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <cstdint>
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
                        "recorded_at"};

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

TEST_CASE("pack admin: a job poll's reference shows in its path, and only for REST",
          "[outbound_pack_admin]") {
    // Catches: a job reference segment that reads as no segment at all (a path of "/"), a pack with
    // a job that is not readable, and a path that reaches an MCP answer.
    std::string text = R"json({
  "pack_format": 1, "registry_version": @REGISTRY@, "name": "job_api", "version": 2,
  "definitions": [{
    "id": "start_export", "effect": "mutation", "method": "post",
    "path_segments": ["exports"],
    "rules": [{"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
              {"status_lo": 400, "status_hi": 401, "outcome": "rejected"}],
    "guarantee": {"class": "none"},
    "job": {"reference": "/job/id", "poll": "check_export",
            "interval_seconds": 30, "max_wait_seconds": 3600,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "failed": [{"pointer": "/state", "op": "eq", "value": "failed"}],
            "running": [{"pointer": "/state", "op": "in", "values": ["queued", "running"]}]}
  }, {
    "id": "check_export", "effect": "read", "method": "get",
    "path_segments": ["jobs", {"$job_ref": true}]
  }]
})json";
    const std::string key = "@REGISTRY@";
    const auto at = text.find(key);
    REQUIRE(at != std::string::npos);
    text.replace(at, key.size(), std::to_string(kOutboundRegistryVersion));

    auto head = summary(3);
    head.name = "job_api";
    head.version = 2;
    head.definition_count = 2;
    const StoredPack pack{
        head, {{"start_export", "mutation", "none"}, {"check_export", "read", ""}}, text};

    const auto rest = pack_view(pack, PackAudience::Rest);
    REQUIRE(rest.has_value());
    CHECK(rest->at("readable") == true);
    CHECK(rest->at("fault").is_null());
    REQUIRE(rest->at("definitions").size() == 2);
    CHECK(rest->at("definitions")[0].at("path") == "/exports");
    CHECK(rest->at("definitions")[1].at("path") == "/jobs/{$job_ref}");

    const auto mcp = pack_view(pack, PackAudience::Mcp);
    REQUIRE(mcp.has_value());
    CHECK(mcp->at("readable") == true);
    REQUIRE(mcp->at("definitions").size() == 2);
    for (const auto& definition : mcp->at("definitions"))
        CHECK_FALSE(definition.contains("path"));
    CHECK_FALSE(has(mcp->dump(), "job_ref"));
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
