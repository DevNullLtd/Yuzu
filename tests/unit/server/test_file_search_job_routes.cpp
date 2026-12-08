// The file search job REST routes: the pure request parse and bounds, the refusal table and the
// status body (file_search_job_api.hpp). No database, no socket and no real process.

#include "file_search_job_api.hpp"

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace api = yuzu::server::file_search_job_api;
using yuzu::server::FileSearchJobStore;
using nlohmann::json;

namespace {

json valid_body() {
    return json{{"root", "/srv"}, {"pattern", "*.log"}, {"agent_ids", json::array({"a1", "a2"})}};
}

std::string refusal_of(const json& body) {
    const auto parsed = api::parse_create_request(body);
    return parsed ? std::string("(parsed)") : parsed.error();
}

bool is_valid_utf8_json(const std::string& text) {
    try {
        static_cast<void>(json(text).dump());
        return true;
    } catch (const json::exception&) {
        return false;
    }
}

} // namespace

// ── the request parse ───────────────────────────────────────────────────────

TEST_CASE("file search job routes: a valid body parses to its spec, ids, confirm and approval id",
          "[file_search_job][routes]") {
    auto body = valid_body();
    body["kinds"] = "both";
    body["confirm"] = true;
    body["approval_id"] = "ticket-1";
    const auto parsed = api::parse_create_request(body);
    REQUIRE(parsed.has_value());
    CHECK(parsed->spec.root == "/srv");
    CHECK(parsed->spec.pattern == "*.log");
    CHECK(parsed->spec.kinds == "both");
    CHECK(parsed->agent_ids == std::vector<std::string>{"a1", "a2"});
    CHECK(parsed->confirm);
    CHECK(parsed->approval_id == "ticket-1");

    const auto minimal = api::parse_create_request(valid_body());
    REQUIRE(minimal.has_value());
    CHECK(minimal->spec.kinds.empty());
    CHECK_FALSE(minimal->confirm);
    CHECK(minimal->approval_id.empty());

    // An empty id list is the runner's refusal (`empty_targets`, with its audit row), not the parse's.
    auto none = valid_body();
    none["agent_ids"] = json::array();
    CHECK(api::parse_create_request(none).has_value());
}

TEST_CASE("file search job routes: a body that is not an object with the three required keys is refused",
          "[file_search_job][routes]") {
    CHECK(refusal_of(json::array()) == "request body must be a JSON object");
    CHECK(refusal_of(json("text")) == "request body must be a JSON object");
    CHECK(refusal_of(json(nullptr)) == "request body must be a JSON object");

    for (const char* missing : {"root", "pattern", "agent_ids"}) {
        auto body = valid_body();
        body.erase(missing);
        INFO(missing);
        CHECK(refusal_of(body) != "(parsed)");
    }
    auto wrong = valid_body();
    wrong["root"] = 5;
    CHECK(refusal_of(wrong) == "root is required and must be a string");
    wrong = valid_body();
    wrong["pattern"] = json::array();
    CHECK(refusal_of(wrong) == "pattern is required and must be a string");
    wrong = valid_body();
    wrong["kinds"] = 5;
    CHECK(refusal_of(wrong) == "kinds must be a string");
    wrong = valid_body();
    wrong["agent_ids"] = "a1";
    CHECK(refusal_of(wrong) == "agent_ids is required and must be an array of strings");
    wrong = valid_body();
    wrong["agent_ids"] = json::array({"a1", 2});
    CHECK(refusal_of(wrong) == "agent_ids must contain only strings");
}

TEST_CASE("file search job routes: an unknown key is refused by name and no other value is echoed",
          "[file_search_job][routes]") {
    for (const char* key : {"scope", "group", "scope_expression", "kind"}) {
        auto body = valid_body();
        body[key] = "x";
        INFO(key);
        CHECK(refusal_of(body) == std::string("unknown request field ") + key);
    }

    // No other value of the request reaches a message: a field that is refused is refused with its
    // fixed text, never with the value it held.
    const auto secret_body = [] {
        return json{{"root", "SECRET-VALUE"},
                    {"pattern", "SECRET-VALUE"},
                    {"kinds", "SECRET-VALUE"},
                    {"agent_ids", json::array({"SECRET-VALUE"})},
                    {"confirm", true},
                    {"approval_id", "SECRET-VALUE"}};
    };
    const auto refused_with = [&](const char* field, const json& wrong) {
        auto body = secret_body();
        body[field] = wrong;
        const auto message = refusal_of(body);
        INFO(field);
        CHECK(message != "(parsed)");
        CHECK(message.find("SECRET") == std::string::npos);
    };
    refused_with("root", json::array({"SECRET-VALUE"}));
    refused_with("pattern", json::array({"SECRET-VALUE"}));
    refused_with("kinds", json::array({"SECRET-VALUE"}));
    refused_with("agent_ids", json("SECRET-VALUE"));
    refused_with("agent_ids", json::array({"SECRET-VALUE", 7}));
    refused_with("confirm", json("SECRET-VALUE"));
    refused_with("approval_id", json("SECRET VALUE")); // a space is outside the token bytes
    refused_with("approval_id", json::array({"SECRET-VALUE"}));
}

TEST_CASE("file search job routes: an unknown key is echoed cut to 64 bytes, as valid UTF-8",
          "[file_search_job][routes]") {
    CHECK(api::kMaxEchoedKeyBytes == 64);

    auto huge = valid_body();
    huge[std::string(1024 * 1024, 'k')] = 1;
    const auto message = refusal_of(huge);
    CHECK(message.size() < 200);
    CHECK(message == "unknown request field " + std::string(64, 'k'));

    // A cut inside a multi-byte sequence: 63 ASCII bytes, then U+00E9 (two bytes) cut after its
    // lead byte. The lead byte maps to one '_', so the message is still valid UTF-8.
    auto cut = valid_body();
    cut[std::string(63, 'a') + "\xC3\xA9"] = 1;
    const auto cut_message = refusal_of(cut);
    CHECK(cut_message == "unknown request field " + std::string(63, 'a') + "_");
    CHECK(is_valid_utf8_json(cut_message));

    // A key that fits, with a multi-byte character, is echoed whole.
    auto fits = valid_body();
    fits["caf\xC3\xA9"] = 1;
    const auto fits_message = refusal_of(fits);
    CHECK(fits_message == "unknown request field caf\xC3\xA9");
    CHECK(is_valid_utf8_json(fits_message));

    // Characters that structure an audit or log line are neutralised.
    auto structural = valid_body();
    structural["a b=c,d"] = 1;
    CHECK(refusal_of(structural) == "unknown request field a_b_c_d");
}

TEST_CASE("file search job routes: confirm is a JSON boolean and an approval id is a bounded token",
          "[file_search_job][routes]") {
    for (const json& bad : {json("true"), json(1), json(0), json(nullptr), json::array()}) {
        auto body = valid_body();
        body["confirm"] = bad;
        INFO(bad.dump());
        CHECK(refusal_of(body) == "confirm must be a JSON boolean");
    }
    auto off = valid_body();
    off["confirm"] = false;
    const auto parsed = api::parse_create_request(off);
    REQUIRE(parsed.has_value());
    CHECK_FALSE(parsed->confirm);

    const auto approval_message = refusal_of([] {
        auto body = valid_body();
        body["approval_id"] = "";
        return body;
    }());
    CHECK(approval_message == "approval_id must be 1 to 128 printable characters");
    for (const json& bad : {json(""), json(5), json(nullptr), json(std::string(129, 'a')),
                            json("has space"), json("tab\t"), json("\x7F"), json("caf\xC3\xA9"),
                            json("line\n")}) {
        auto body = valid_body();
        body["approval_id"] = bad;
        INFO(bad.dump());
        CHECK(refusal_of(body) == approval_message);
    }
    for (const std::string good : {std::string(128, 'a'), std::string("t"), std::string("~!"),
                                   std::string("a-b_c.d")}) {
        auto body = valid_body();
        body["approval_id"] = good;
        INFO(good);
        const auto ok = api::parse_create_request(body);
        REQUIRE(ok.has_value());
        CHECK(ok->approval_id == good);
    }
}

TEST_CASE("file search job routes: the id list holds at most 10000 ids", "[file_search_job][routes]") {
    CHECK(api::kMaxJobTargets == 10000);

    json ids = json::array();
    for (std::size_t i = 0; i < api::kMaxJobTargets; ++i)
        ids.push_back("agent-" + std::to_string(i));
    auto body = valid_body();
    body["agent_ids"] = ids;
    const auto at_limit = api::parse_create_request(body);
    REQUIRE(at_limit.has_value());
    CHECK(at_limit->agent_ids.size() == 10000);

    ids.push_back("one-more");
    body["agent_ids"] = ids;
    CHECK(refusal_of(body) == "agent_ids has more than 10000 entries");
}

// ── the refusal table ───────────────────────────────────────────────────────

TEST_CASE("file search job routes: each refusal token has its status, retry hint and permission",
          "[file_search_job][routes]") {
    CHECK(api::kRetryAfterMs == 5000);

    struct Expect {
        const char* token;
        int http;
        bool retryable;
        bool audit_failed;
        const char* permission;
    };
    const std::vector<Expect> expected{
        // the runner's create and cancel tokens
        {"invalid_root", 400, false, false, ""},
        {"invalid_pattern", 400, false, false, ""},
        {"invalid_kinds", 400, false, false, ""},
        {"invalid_targets", 400, false, false, ""},
        {"empty_targets", 400, false, false, ""},
        {"confirmation_required", 400, false, false, ""},
        {"forensics_read_required", 403, false, false, "Forensics:Read"},
        {"creator_not_administrator", 403, false, false, ""},
        {"approval_refused", 403, false, false, ""},
        {"unavailable", 503, true, false, ""},
        {"audit_unavailable", 503, true, true, ""},
        {"not_found", 404, false, false, ""},
        // the approval mint
        {"approval_cap_reached", 429, false, false, ""},
        {"approval_unavailable", 503, true, false, ""},
        {"approval_queue_full", 503, false, false, ""},
        {"approval_submit_failed", 500, false, false, ""},
    };
    REQUIRE(api::kRefusals.size() == expected.size());
    for (const auto& e : expected) {
        const auto& r = api::refusal_for(e.token);
        INFO(e.token);
        CHECK(r.token == e.token);
        CHECK(r.http == e.http);
        CHECK(r.retryable == e.retryable);
        CHECK(r.audit_failed == e.audit_failed);
        CHECK(r.permission == e.permission);
        CHECK_FALSE(r.message.empty());
    }
    // One row per token.
    for (const auto& a : api::kRefusals)
        CHECK(std::ranges::count_if(api::kRefusals, [&](const auto& b) { return b.token == a.token; }) == 1);

    // A token the table does not know is a server fault with no hint.
    const auto& unknown = api::refusal_for("something_else");
    CHECK(unknown.http == 500);
    CHECK_FALSE(unknown.retryable);
    CHECK_FALSE(unknown.audit_failed);
    CHECK(unknown.permission.empty());
    CHECK(api::refusal_for("").http == 500);
}

// ── the status body ─────────────────────────────────────────────────────────

TEST_CASE("file search job routes: the status body holds the request, the state and the device counts",
          "[file_search_job][routes]") {
    FileSearchJobStore::JobView view;
    view.job.job_id = "j1";
    view.job.created_by = "alice";
    view.job.root = "/srv";
    view.job.pattern = "*.log";
    view.job.kinds = "files";
    view.job.status = "running";
    view.job.total = 7;
    view.job.created_at_ms = 1000;
    view.job.deadline_at_ms = 90000;
    view.job.completed_at_ms = 0;
    view.devices = {.pending = 1, .in_flight = 2, .done = 3, .capped = 4, .unknown = 5, .failed = 6};

    const json active = api::status_json(view);
    CHECK(active.size() == 11);
    CHECK(active.at("job_id") == "j1");
    CHECK(active.at("status") == "running");
    CHECK(active.at("reason") == "");
    CHECK(active.at("root") == "/srv");
    CHECK(active.at("pattern") == "*.log");
    CHECK(active.at("kinds") == "files");
    CHECK(active.at("total") == 7);
    CHECK(active.at("created_at_ms") == 1000);
    CHECK(active.at("deadline_at_ms") == 90000);
    CHECK(active.at("completed_at_ms").is_null()); // null while the job is active
    const json& devices = active.at("devices");
    CHECK(devices.size() == 6);
    CHECK(devices.at("pending") == 1);
    CHECK(devices.at("in_flight") == 2);
    CHECK(devices.at("done") == 3);
    CHECK(devices.at("capped") == 4);
    CHECK(devices.at("unknown") == 5);
    CHECK(devices.at("failed") == 6);
    // No creator, no approval and no match appears in the body.
    CHECK_FALSE(active.contains("created_by"));
    CHECK_FALSE(active.contains("approval_id"));

    view.job.status = "canary";
    CHECK(api::status_json(view).at("completed_at_ms").is_null());

    view.job.status = "cancelled";
    view.job.reason = "cancelled";
    view.job.completed_at_ms = 5000;
    const json ended = api::status_json(view);
    CHECK(ended.at("status") == "cancelled");
    CHECK(ended.at("reason") == "cancelled");
    CHECK(ended.at("completed_at_ms") == 5000);
}
