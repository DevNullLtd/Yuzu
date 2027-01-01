/**
 * test_outbound_pack_routes.cpp -- /api/v1/outbound/packs over an in-process TestRouteSink (no
 * socket), with fake PackReads closures and a fake import closure. The fakes record the order in
 * which the gates, the audit rows and the import are called, so the order of the handler is
 * pinned. The cases that need the real gates (a service-scoped token, RBAC off, a custom role that
 * holds OutboundPack:Write) build them over Postgres and carry [pg].
 *
 * The sink runs no pre-routing stage: the body cap and the MFA step-up chokepoint are not
 * modelled, so what it shows of them is the handler's own copy (the size check and the
 * `step_up_fn` call).
 */
#include "outbound_pack_routes.hpp"

#include "auth_routes.hpp"
#include "authz_topology_floor.hpp"
#include "outbound_pack_admin.hpp"
#include "outbound_pack_store.hpp" // a test may hold the store: the routes themselves take closures
#include "oidc_provider.hpp"
#include "outbound_registry.hpp"
#include "rbac_admin_predicate.hpp" // kRbacAdminGate*AuditReason
#include "rbac_store.hpp"
#include "revocation_source_admin_gate.hpp"
#include "rest_admin_session_denials.hpp" // mcp_token_denial_audit_detail
#include "pg/pg_raii.hpp"
#include "step_up_gate.hpp"   // StepUpChokepointDeps
#include "step_up_policy.hpp" // step_up_policy_for
#include "step_up_wiring.hpp" // detail::run_post_read_stage
#include "sha256_hex.hpp"
#include "test_api_token_pg_helper.hpp"  // ApiTokenStorePg
#include "test_rbac_admin_surface_harness.hpp" // RbacRoleHarness
#include "test_rbac_store_pg_helper.hpp" // RbacStorePg
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <libpq-fe.h>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp> // Config

#include <cctype>
#include <chrono>
#include <cstdint>
#include <expected>
#include <initializer_list>
#include <memory>
#include <optional>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace yuzu::server;
namespace ob = yuzu::server::outbound;
using yuzu::server::test::TestRouteSink;
using json = nlohmann::json;
using namespace std::string_literals;

namespace {

constexpr const char* kBase = "/api/v1/outbound/packs";

std::string pack_text() {
    return std::string{R"json({"pack_format":1,"registry_version":)json"} +
           std::to_string(ob::kOutboundRegistryVersion) +
           R"json(,"name":"sample_api","version":3,"definitions":[)json"
           R"json({"id":"ping","effect":"read","method":"get",)json"
           R"json("path_segments":["records",{"$var":"item"}],"variables":[)json"
           R"json({"name":"item","type":"string","data_class":"operational","max_len":32}]}]})json";
}

/// Text inside an imported file that no answer and no audit row may hold.
constexpr const char* kMarker = "zzmarkerpath";

/// An importable pack (its name starts with custom_) whose path holds the marker.
std::string import_text(const std::string& name = "custom_sample", int version = 3) {
    return std::string{R"json({"pack_format":1,"registry_version":)json"} +
           std::to_string(ob::kOutboundRegistryVersion) + R"json(,"name":")json" + name +
           R"json(","version":)json" + std::to_string(version) +
           R"json(,"definitions":[{"id":"ping","effect":"read","method":"get",)json"
           R"json("path_segments":[")json" +
           kMarker +
           R"json(",{"$var":"item"}],"variables":[)json"
           R"json({"name":"item","type":"string","data_class":"operational","max_len":32}]}]})json";
}

std::string digest_of(const std::string& text) {
    const auto digest = sha256_hex(text);
    REQUIRE(digest.has_value());
    return *digest;
}

/// Percent-encodes everything but letters, digits and "-._~", as a client builds a query.
std::string encoded(const std::string& text) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    for (const unsigned char c : text) {
        if (std::isalnum(c) != 0 || c == '-' || c == '.' || c == '_' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[c >> 4];
            out += kHex[c & 0x0F];
        }
    }
    return out;
}

ob::StoredPack stored_pack(std::int64_t id, std::string content = pack_text()) {
    ob::StoredPack pack{};
    pack.summary = {id,
                    "shipped",
                    "sample_api",
                    3,
                    1,
                    static_cast<std::int64_t>(ob::kOutboundRegistryVersion),
                    std::string(64, 'a'),
                    static_cast<std::int64_t>(content.size()),
                    1,
                    "ref-text",
                    "recorder-text",
                    "build-1.2.3",
                    "2026-12-30T21:04:05Z"};
    pack.definitions = {{"ping", "read", ""}};
    pack.content = std::move(content);
    return pack;
}

/// The routes over fake gates and reads, which record the order in which they are called.
struct Harness {
    std::vector<std::string> events; // "auth", "perm:<type>:<op>", "list", "get:<id>"
    bool authenticated{true};
    bool allowed{true};
    bool wire_auth{true};
    bool wire_perm{true};
    bool wire_list{true};
    bool wire_get{true};
    std::vector<ob::StoredPack> packs{stored_pack(1), stored_pack(7)};
    std::int64_t total{-1};
    std::optional<ob::PackReadError> list_error;
    std::optional<ob::PackReadError> get_error;

    // The import's gates and seams.
    struct AuditRow {
        std::string action, result, type, id, detail;
    };
    struct Import {
        std::string account, name, bytes, origin;
    };
    std::string mcp_tier;
    std::string scope_service;
    std::string principal_kind{"human"};
    std::string auth_source{"api_token"};
    bool wire_import{true};
    bool wire_audit{true};
    bool wire_admin{true};
    bool step_up_ok{true};
    /// The administrator decisions in order; an exhausted list answers `kAdmin`.
    std::vector<revocation_source::AdminDecision::Outcome> admin_script;
    std::size_t admin_calls{0};
    std::set<std::string> audit_fails; // results whose row is not persisted
    std::vector<AuditRow> audit;
    std::vector<std::string> scope_counts;
    std::vector<Import> imports;
    std::optional<ob::PackImportFault> import_fault;
    bool import_throws{false};
    bool already_stored{false};
    /// When set, authentication, the permission gate and the same-site session come from these
    /// real gates instead of the fakes (the fakes still record the order).
    AuthRoutes* real_gates{nullptr};

    OutboundPackRoutes routes;
    TestRouteSink sink; // after the route owner

    [[nodiscard]] int reads() const {
        int n = 0;
        for (const auto& e : events)
            n += e == "list" || e.rfind("get:", 0) == 0;
        return n;
    }

    void start() {
        OutboundPackRoutes::Deps deps;
        if (wire_auth)
            deps.auth_fn = [this](const httplib::Request&,
                                  httplib::Response& res) -> std::optional<auth::Session> {
                events.push_back("auth");
                if (!authenticated) {
                    res.status = 401;
                    return std::nullopt;
                }
                auth::Session s;
                s.username = "alice";
                s.role = auth::Role::admin;
                s.mcp_tier = mcp_tier;
                s.token_scope_service = scope_service;
                s.principal_kind = principal_kind;
                s.auth_source = auth_source;
                return s;
            };
        if (wire_perm)
            deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                events.push_back("perm:" + type + ":" + op);
                if (!allowed) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403,"message":"no"}})", "application/json");
                }
                return allowed;
            };
        if (wire_list)
            deps.reads.list = [this]() -> std::expected<ob::StoredPackList, ob::PackReadError> {
                events.push_back("list");
                if (list_error)
                    return std::unexpected(*list_error);
                ob::StoredPackList list{};
                for (const auto& pack : packs)
                    list.packs.push_back(pack.summary);
                list.total = total >= 0 ? total : static_cast<std::int64_t>(packs.size());
                return list;
            };
        if (wire_get)
            deps.reads.get =
                [this](std::int64_t id) -> std::expected<ob::StoredPack, ob::PackReadError> {
                events.push_back("get:" + std::to_string(id));
                if (get_error)
                    return std::unexpected(*get_error);
                for (const auto& pack : packs)
                    if (pack.summary.id == id)
                        return pack;
                return std::unexpected(ob::PackReadError::NotFound);
            };
        if (wire_audit)
            deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                                   const std::string& result, const std::string& type,
                                   const std::string& id, const std::string& detail) {
                events.push_back("audit:" + result);
                if (audit_fails.count(result) != 0)
                    return false;
                audit.push_back({action, result, type, id, detail});
                return true;
            };
        if (wire_admin)
            deps.admin_fn = [this](const auth::Session&, bool is_write) {
                using O = revocation_source::AdminDecision::Outcome;
                events.push_back(is_write ? "admin:write" : "admin:read");
                const auto outcome =
                    admin_calls < admin_script.size() ? admin_script[admin_calls] : O::kAdmin;
                ++admin_calls;
                if (outcome == O::kDenied)
                    return revocation_source::AdminDecision{O::kDenied, "not an administrator",
                                                            "administrator authority is required"};
                if (outcome == O::kUnavailable)
                    return revocation_source::AdminDecision{
                        O::kUnavailable, "role table unreadable",
                        "the administrator check is unavailable"};
                return revocation_source::AdminDecision{O::kAdmin, {}, {}};
            };
        deps.write_gate =
            WriteGate{[this](const httplib::Request&) -> std::optional<auth::Session> {
                          events.push_back("same_site");
                          auth::Session s;
                          s.username = "alice";
                          s.auth_source = auth_source;
                          return s;
                      },
                      {}};
        deps.step_up_fn = [this](const httplib::Request&, httplib::Response& res,
                                 const auth::Session&, const std::string& label) {
            events.push_back("step_up:" + label);
            if (!step_up_ok)
                res.status = 401;
            return step_up_ok;
        };
        deps.service_scope_denied_fn = [this](const std::string& permission) {
            scope_counts.push_back(permission);
        };
        if (wire_import)
            deps.import_fn = [this](const ob::CheckedPackImport& checked,
                                    const std::string& account)
                -> std::expected<ob::PackImportResult, ob::PackImportFault> {
                events.push_back("import");
                imports.push_back(
                    {account, checked.pack.name(), std::string{checked.bytes}, checked.origin});
                if (import_throws)
                    throw std::runtime_error{std::string{"failed near "} + kMarker};
                if (import_fault)
                    return std::unexpected(*import_fault);
                const auto registry = static_cast<std::int64_t>(checked.pack.registry_version());
                const auto size = static_cast<std::int64_t>(checked.bytes.size());
                const auto count = static_cast<std::int64_t>(checked.pack.definitions().size());
                ob::StoredPackSummary summary{11,
                                              "imported",
                                              checked.pack.name(),
                                              checked.pack.version(),
                                              1,
                                              registry,
                                              digest_of(std::string{checked.bytes}),
                                              size,
                                              count,
                                              checked.origin,
                                              account,
                                              "build-1.2.3",
                                              "2027-01-01T08:30:00Z"};
                return ob::PackImportResult{summary, already_stored};
            };
        if (real_gates != nullptr) {
            deps.auth_fn = [this](const httplib::Request& req, httplib::Response& res) {
                events.push_back("auth");
                return real_gates->require_auth(req, res);
            };
            deps.perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                events.push_back("perm:" + type + ":" + op);
                return real_gates->require_permission(req, res, type, op);
            };
            deps.write_gate.resolve_session = [this](const httplib::Request& req) {
                return real_gates->resolve_session(req);
            };
        }
        routes.register_routes(sink, std::move(deps));
    }

    std::unique_ptr<httplib::Response> get(const std::string& suffix = {}) {
        auto res = sink.dispatch("GET", kBase + suffix);
        REQUIRE(res);
        return res;
    }

    /// The import request: `query` after the '?', `body` as the file.
    std::unique_ptr<httplib::Response>
    post(const std::string& query, const std::string& body,
         const std::string& content_type = "application/octet-stream",
         const std::unordered_map<std::string, std::string>& headers = {}) {
        auto res = sink.dispatch("POST", kBase + ("?" + query), body, content_type, headers);
        REQUIRE(res);
        return res;
    }

    /// A good query for `body`: its digest and an origin.
    static std::string query_for(const std::string& body, const std::string& origin = "ticket-42") {
        return "sha256=" + digest_of(body) + "&origin=" + encoded(origin);
    }

    [[nodiscard]] int imports_made() const { return static_cast<int>(imports.size()); }
    [[nodiscard]] std::vector<std::string> results() const {
        std::vector<std::string> out;
        for (const auto& row : audit)
            out.push_back(row.result);
        return out;
    }
};

json data_of(const httplib::Response& res) {
    INFO(res.body);
    return json::parse(res.body).at("data");
}

json error_of(const httplib::Response& res) {
    INFO(res.body);
    return json::parse(res.body).at("error");
}

/// A request that was refused by a gate or answered with an error never carries a cacheable body.
void check_private(const httplib::Response& res) {
    CHECK(res.get_header_value("Cache-Control") == "no-store, private");
    CHECK(res.get_header_value("Vary") == "Authorization, Cookie, X-Yuzu-Token");
    CHECK_FALSE(res.get_header_value("X-Correlation-Id").empty());
}

} // namespace

TEST_CASE("outbound pack routes: the list is the REST view of the store's answer, private and "
          "audited by nothing",
          "[outbound_pack_routes]") {
    Harness h;
    h.start();
    const auto res = h.get();
    REQUIRE(res->status == 200);
    check_private(*res);
    CHECK(res->get_header_value("Content-Type").find("application/json") == 0);
    const auto body = json::parse(res->body);
    CHECK(body.at("meta").at("api_version") == "v1");
    ob::StoredPackList list{};
    for (const auto& pack : h.packs)
        list.packs.push_back(pack.summary);
    list.total = 2;
    CHECK(body.at("data") == ob::pack_list_view(list, ob::PackAudience::Rest));
    CHECK(data_of(*res).at("packs").at(0).at("recorded_by") == "recorder-text");
    CHECK(data_of(*res).at("packs").at(0).at("source_ref") == "ref-text");
    CHECK(data_of(*res).at("truncated") == false);
    // The gates, then the read.
    CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Read", "list"});

    h.total = 1500; // more are stored than listed
    CHECK(data_of(*h.get()).at("truncated") == true);
    CHECK(data_of(*h.get()).at("total") == 1500);
}

TEST_CASE("outbound pack routes: one version shows its definitions, the path included",
          "[outbound_pack_routes]") {
    Harness h;
    h.start();
    const auto res = h.get("/7");
    REQUIRE(res->status == 200);
    check_private(*res);
    const auto expected = ob::pack_view(h.packs[1], ob::PackAudience::Rest);
    REQUIRE(expected.has_value());
    CHECK(data_of(*res) == *expected);
    CHECK(data_of(*res).at("readable") == true);
    CHECK(data_of(*res).at("definitions").at(0).at("path") == "/records/{item}");
    CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Read", "get:7"});
}

TEST_CASE("outbound pack routes: a version whose bytes do not parse is a 200 with the rows alone",
          "[outbound_pack_routes]") {
    Harness h;
    h.packs.push_back(stored_pack(9, "not a pack"));
    h.start();
    const auto res = h.get("/9");
    REQUIRE(res->status == 200);
    CHECK(data_of(*res).at("readable") == false);
    CHECK_FALSE(data_of(*res).at("fault").at("code").get<std::string>().empty());
    CHECK(data_of(*res).at("definitions").at(0).at("path").is_null());
    CHECK(data_of(*res).at("definitions").at(0).at("method").is_null());
    // The bytes are served.
    const auto bytes = h.get("/9/content");
    CHECK(bytes->status == 200);
    CHECK(bytes->body == "not a pack");
}

TEST_CASE("outbound pack routes: the content is the exact bytes, as an attachment named by the "
          "parsed number",
          "[outbound_pack_routes]") {
    Harness h;
    // A NUL and a byte that is not UTF-8, which no text conversion keeps.
    const std::string raw = "{\"a\":\"\0\xff\xfe\"}\n\r"s;
    h.packs = {stored_pack(7, raw), stored_pack(8)};
    h.start();
    const auto res = h.get("/7/content");
    REQUIRE(res->status == 200);
    CHECK(res->body == raw);
    CHECK(res->body.size() == raw.size());
    CHECK(res->get_header_value("Content-Type") == "application/octet-stream");
    CHECK(res->get_header_value("Content-Disposition") ==
          "attachment; filename=\"outbound-pack-7.json\"");
    CHECK(res->get_header_value("X-Content-Type-Options") == "nosniff");
    check_private(*res);

    // Leading zeros name the same version, and the file name carries the number, not the path text.
    const auto padded = h.get("/0007/content");
    REQUIRE(padded->status == 200);
    CHECK(padded->body == raw);
    CHECK(padded->get_header_value("Content-Disposition") ==
          "attachment; filename=\"outbound-pack-7.json\"");

    // The bytes of a valid pack are exactly the stored text.
    const auto valid = h.get("/8/content");
    CHECK(valid->body == pack_text());
}

TEST_CASE("outbound pack routes: a damaged version answers its error and never its bytes",
          "[outbound_pack_routes]") {
    for (const char* suffix : {"/7", "/7/content"}) {
        INFO(suffix);
        // The read finds the bytes differ from the stored digest.
        Harness read_finds;
        read_finds.get_error = ob::PackReadError::Damaged;
        read_finds.start();
        const auto a = read_finds.get(suffix);
        CHECK(a->status == 500);
        CHECK(error_of(*a).at("reason") == "damaged");
        CHECK(error_of(*a).at("retry_after_ms").is_null());
        CHECK(a->body.find("sample_api") == std::string::npos);
        check_private(*a);

        // The bytes parse but the definition rows differ from the pack's.
        Harness rows_differ;
        rows_differ.packs[1].definitions = {{"ping", "mutation", "receiver_dedup"}};
        rows_differ.start();
        const auto b = rows_differ.get(suffix);
        CHECK(b->status == 500);
        CHECK(error_of(*b).at("reason") == "damaged");
        CHECK(b->body.find("sample_api") == std::string::npos);
        CHECK(b->body.find("records") == std::string::npos);
        CHECK(b->get_header_value("Content-Disposition").empty());
    }
}

TEST_CASE("outbound pack routes: every read error is its status, its reason and its retry hint",
          "[outbound_pack_routes]") {
    struct Row {
        ob::PackReadError error;
        int status;
        const char* reason;
        bool hint;
    };
    for (const Row& row :
         {Row{ob::PackReadError::NotFound, 404, "not_found", false},
          Row{ob::PackReadError::Damaged, 500, "damaged", false},
          Row{ob::PackReadError::StoreUnavailable, 503, "store_unavailable", true}}) {
        INFO(row.reason);
        for (const char* suffix : {"", "/7", "/7/content"}) {
            INFO(suffix);
            Harness h;
            h.list_error = row.error;
            h.get_error = row.error;
            h.start();
            const auto res = h.get(suffix);
            CHECK(res->status == row.status);
            const auto error = error_of(*res);
            CHECK(error.at("reason") == row.reason);
            CHECK(error.at("code") == row.status);
            if (row.hint)
                CHECK(error.at("retry_after_ms") == 5000);
            else
                CHECK(error.at("retry_after_ms").is_null());
            CHECK_FALSE(error.at("message").get<std::string>().empty());
            CHECK_FALSE(error.at("correlation_id").get<std::string>().empty());
            check_private(*res);
        }
    }
}

TEST_CASE("outbound pack routes: an id that is 0 or does not fit is an unknown id, never read",
          "[outbound_pack_routes]") {
    Harness h;
    h.start();
    for (const char* digits :
         {"0", "00", "9223372036854775808", "18446744073709551616", "99999999999999999999999999"}) {
        INFO(digits);
        for (const char* tail : {"", "/content"}) {
            const auto res = h.get(std::string{"/"} + digits + tail);
            CHECK(res->status == 404);
            CHECK(error_of(*res).at("reason") == "not_found");
            CHECK(error_of(*res).at("retry_after_ms").is_null());
        }
    }
    CHECK(h.reads() == 0); // the gates ran; the store was never asked
    // The largest id that fits is asked for, and the store says it holds none.
    const auto max = h.get("/9223372036854775807");
    CHECK(max->status == 404);
    CHECK(h.events.back() == "get:9223372036854775807");
    // A path that is not digits is no route at all.
    for (const char* path : {"/-1", "/abc", "/1.5", "/1/other", "/ 1"})
        CHECK_FALSE(h.sink.dispatch("GET", kBase + std::string{path}));
}

TEST_CASE("outbound pack routes: nothing is read before the gates pass", "[outbound_pack_routes]") {
    for (const char* suffix : {"", "/7", "/7/content"}) {
        INFO(suffix);
        {
            Harness h;
            h.authenticated = false;
            h.start();
            const auto res = h.get(suffix);
            CHECK(res->status == 401);
            check_private(*res);
            CHECK(h.events == std::vector<std::string>{"auth"}); // not even the permission check
            CHECK(res->body.find("sample_api") == std::string::npos);
        }
        {
            Harness h;
            h.allowed = false;
            h.start();
            const auto res = h.get(suffix);
            CHECK(res->status == 403);
            check_private(*res);
            CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Read"});
            CHECK(h.reads() == 0);
            CHECK(res->body.find("sample_api") == std::string::npos);
            CHECK(res->get_header_value("Content-Disposition").empty());
        }
    }
}

TEST_CASE("outbound pack routes: an unwired gate or read answers 503 and reads nothing",
          "[outbound_pack_routes]") {
    for (const char* which : {"auth", "perm", "list", "get"}) {
        INFO(which);
        Harness h;
        h.wire_auth = std::string{which} != "auth";
        h.wire_perm = std::string{which} != "perm";
        h.wire_list = std::string{which} != "list";
        h.wire_get = std::string{which} != "get";
        h.start();
        for (const char* suffix : {"", "/7", "/7/content"}) {
            INFO(suffix);
            const auto res = h.get(suffix);
            CHECK(res->status == 503);
            check_private(*res);
            CHECK(res->body.find("sample_api") == std::string::npos);
        }
        CHECK(h.reads() == 0);
        CHECK(h.events.empty()); // not even a gate ran
    }
}

TEST_CASE("outbound pack routes: exactly the three GETs and the one POST are routed",
          "[outbound_pack_routes]") {
    Harness h;
    h.start();
    // The routed set: GET on the three paths and POST on the collection. Nothing else, so no
    // route can replace, change or remove a stored version.
    const auto body = import_text();
    for (const char* suffix : {"", "/7", "/7/content"}) {
        INFO(suffix);
        CHECK(h.sink.dispatch("GET", kBase + std::string{suffix}));
        const bool post_routed = std::string{suffix}.empty();
        CHECK(static_cast<bool>(h.sink.dispatch("POST", kBase + std::string{suffix}, body)) ==
              post_routed);
        for (const char* method : {"PUT", "DELETE", "PATCH", "OPTIONS"})
            CHECK_FALSE(h.sink.dispatch(method, kBase + std::string{suffix}, "{}"));
    }
    // No route names a version for the POST or anything below the content.
    CHECK_FALSE(h.sink.dispatch("POST", kBase + std::string{"/7/content"}, body));
    CHECK_FALSE(h.sink.dispatch("GET", kBase + std::string{"/7/content/x"}));
}

namespace {

const std::string kStepUpEvent = "step_up:POST /api/v1/outbound/packs";
const std::string kImportAction = "outbound.pack.import";

/// The events of a request that passed every gate and then stopped: up to and including step-up.
std::vector<std::string> gates_passed() {
    return {"auth", "perm:OutboundPack:Write", "admin:write", "same_site", kStepUpEvent};
}

std::vector<std::string> with_tail(std::vector<std::string> events,
                                   std::initializer_list<const char*> tail) {
    for (const char* event : tail)
        events.emplace_back(event);
    return events;
}

/// No byte of the file is in an answer (body or headers) or in any audit row.
void check_no_file(const Harness& h, const httplib::Response& res) {
    CHECK(res.body.find(kMarker) == std::string::npos);
    for (const auto& [name, value] : res.headers) {
        INFO(name);
        CHECK(value.find(kMarker) == std::string::npos);
    }
    for (const auto& row : h.audit) {
        CHECK(row.action.find(kMarker) == std::string::npos);
        CHECK(row.id.find(kMarker) == std::string::npos);
        CHECK(row.detail.find(kMarker) == std::string::npos);
    }
}

std::string fields_of(const std::string& body, const std::string& name, int version,
                      const std::string& origin) {
    return "name=" + name + " version=" + std::to_string(version) + " digest=" + digest_of(body) +
           " size=" + std::to_string(body.size()) +
           " registry_version=" + std::to_string(ob::kOutboundRegistryVersion) +
           " definitions=1 origin=" + origin;
}

std::string cid_of(const httplib::Response& res) {
    return res.get_header_value("X-Correlation-Id");
}

/// Every 503 of an import that stored nothing says the same, in the same words: this request
/// stored nothing, and an earlier request with the same file may have stored it, so the file is
/// sent again.
void check_stored_nothing(const httplib::Response& res) {
    const auto error = json::parse(res.body).at("error");
    const auto message = error.at("message").get<std::string>();
    const auto remediation = error.at("remediation").get<std::string>();
    CHECK(message.find("this request stored nothing") != std::string::npos);
    CHECK(remediation == std::string{ob::kSendSameFileAgain});
    CHECK(remediation.find("earlier request with this file had no clear answer") !=
          std::string::npos);
    CHECK(remediation.find("send the same file again") != std::string::npos);
}

} // namespace

TEST_CASE("outbound pack import: a new pack is 201, in the order of the handler, with its two rows",
          "[outbound_pack_routes][import]") {
    // Catches: a gate out of order or missing, the second administrator check missing, a row
    // written after the store is asked, an origin that reaches an audit row unfiltered, the
    // account that is not the session's, and a file byte in an answer or a row.
    Harness h;
    h.start();
    const auto body = import_text();
    const auto res = h.post(Harness::query_for(body, "ticket 42=a,b"), body);
    REQUIRE(res->status == 201);
    check_private(*res);
    CHECK(res->get_header_value("Location") == "/api/v1/outbound/packs/11");
    CHECK_FALSE(res->has_header("Sec-Audit-Failed"));
    const auto data = data_of(*res);
    CHECK(data.at("already_stored") == false);
    CHECK(data.at("id") == 11);
    CHECK(data.at("source") == "imported");
    CHECK(data.at("source_note") == "imported, not checked by Yuzu");
    CHECK(data.at("recorded_by") == "alice");
    CHECK(data.at("source_ref") == "ticket 42=a,b");
    CHECK(data.at("digest") == digest_of(body));
    CHECK_FALSE(data.contains("audit_persisted"));
    CHECK(h.events ==
          with_tail(gates_passed(), {"admin:write", "audit:attempted", "import", "audit:success"}));
    REQUIRE(h.imports.size() == 1);
    CHECK(h.imports[0].account == "alice");
    CHECK(h.imports[0].name == "custom_sample");
    CHECK(h.imports[0].bytes == body);
    CHECK(h.imports[0].origin == "ticket 42=a,b");

    const auto cid = cid_of(*res);
    REQUIRE(h.audit.size() == 2);
    const auto fields = fields_of(body, "custom_sample", 3, "ticket_42_a_b");
    CHECK(h.audit[0].action == kImportAction);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[0].type == "OutboundPack");
    CHECK(h.audit[0].id == "new");
    CHECK(h.audit[0].detail == "cid=" + cid + " " + fields);
    CHECK(h.audit[1].action == kImportAction);
    CHECK(h.audit[1].result == "success");
    CHECK(h.audit[1].type == "OutboundPack");
    CHECK(h.audit[1].id == "11");
    CHECK(h.audit[1].detail == "cid=" + cid + " " + fields + " already_stored=false");
    check_no_file(h, *res);
}

TEST_CASE("outbound pack import: the same bytes again are a 200 that says so, with no Location",
          "[outbound_pack_routes][import]") {
    // Catches: a repeat answered as new, a Location as if this call created the version, and a
    // success row that says it was not stored before.
    Harness h;
    h.already_stored = true;
    h.start();
    const auto body = import_text();
    const auto res = h.post(Harness::query_for(body), body);
    REQUIRE(res->status == 200);
    CHECK(data_of(*res).at("already_stored") == true);
    CHECK(data_of(*res).at("id") == 11);
    CHECK_FALSE(res->has_header("Location"));
    REQUIRE(h.results() == std::vector<std::string>{"attempted", "success"});
    CHECK(h.audit[1].detail == "cid=" + cid_of(*res) + " " +
                                   fields_of(body, "custom_sample", 3, "ticket-42") +
                                   " already_stored=true");
    check_no_file(h, *res);
}

TEST_CASE("outbound pack import: each refusal before the store answers its status and reason, "
          "writes one row and stores nothing",
          "[outbound_pack_routes][import]") {
    // Catches: a check whose refusal is not its own status or reason, a refusal that reaches the
    // store, a refusal with no audit row or two, a digest left out of a mismatch, and a byte of
    // the file in an answer or a row.
    const auto good = import_text();
    const auto d = digest_of(good);
    const auto big = std::string(ob::kMaxImportBytes + 1, ' ');
    auto with_marker_key = good;
    with_marker_key.insert(1, "\"zzmarkerkey\":1,");
    struct Case {
        std::string label;
        std::string query;
        std::string body;
        std::string content_type;
        int status;
        std::string reason;
        std::string detail; // after "cid=<cid> "
    };
    const std::string octet = "application/octet-stream";
    const std::vector<Case> cases{
        {"no sha256", "origin=o", good, octet, 400, "invalid_sha256", "reason=invalid_sha256"},
        {"sha256 twice", "sha256=" + d + "&sha256=" + std::string(64, '0') + "&origin=o", good,
         octet, 400, "invalid_sha256", "reason=invalid_sha256"},
        {"sha256 short", "sha256=" + d.substr(0, 63) + "&origin=o", good, octet, 400,
         "invalid_sha256", "reason=invalid_sha256"},
        {"sha256 not hex", "sha256=" + std::string(64, 'g') + "&origin=o", good, octet, 400,
         "invalid_sha256", "reason=invalid_sha256"},
        {"no origin", "sha256=" + d, good, octet, 400, "invalid_origin", "reason=invalid_origin"},
        {"origin twice", "sha256=" + d + "&origin=a&origin=b", good, octet, 400, "invalid_origin",
         "reason=invalid_origin"},
        {"origin empty", "sha256=" + d + "&origin=", good, octet, 400, "invalid_origin",
         "reason=invalid_origin"},
        {"origin too long", "sha256=" + d + "&origin=" + std::string(201, 'o'), good, octet, 400,
         "invalid_origin", "reason=invalid_origin"},
        {"origin with a line end", "sha256=" + d + "&origin=a%0Ab", good, octet, 400,
         "invalid_origin", "reason=invalid_origin"},
        {"digest of other bytes", "sha256=" + digest_of(good + " ") + "&origin=o", good, octet, 400,
         "digest_mismatch",
         "reason=digest_mismatch stated=" + digest_of(good + " ") + " actual=" + d},
        {"not a pack", "sha256=" + digest_of("not json") + "&origin=o", "not json", octet, 400,
         "invalid_pack", "reason=invalid_pack pack_fault=json:malformed where="},
        {"a key the format does not have", Harness::query_for(with_marker_key, "o"),
         with_marker_key, octet, 400, "invalid_pack", ""},
        {"a shipped-style name", Harness::query_for(import_text("servicenow_table"), "o"),
         import_text("servicenow_table"), octet, 400, "name_reserved", "reason=name_reserved"},
        {"one byte over 256 KiB", "sha256=" + digest_of(big) + "&origin=o", big, octet, 413,
         "too_large", "reason=too_large"},
        {"a form-encoded body", Harness::query_for(good, "o"), good,
         "application/x-www-form-urlencoded", 415, "unsupported_media_type",
         "reason=unsupported_media_type"},
        {"text/plain", Harness::query_for(good, "o"), good, "text/plain", 415,
         "unsupported_media_type", "reason=unsupported_media_type"},
        {"multipart", Harness::query_for(good, "o"), good, "multipart/form-data; boundary=x", 415,
         "unsupported_media_type", "reason=unsupported_media_type"},
        {"no content type", Harness::query_for(good, "o"), good, "", 415, "unsupported_media_type",
         "reason=unsupported_media_type"},
    };
    for (const auto& c : cases) {
        INFO(c.label);
        Harness h;
        h.start();
        const auto res = h.post(c.query, c.body, c.content_type);
        CHECK(res->status == c.status);
        const auto error = error_of(*res);
        CHECK(error.at("reason") == c.reason);
        CHECK(error.at("retry_after_ms").is_null());
        CHECK_FALSE(error.at("message").get<std::string>().empty());
        check_private(*res);
        CHECK(h.imports_made() == 0);
        CHECK(h.events == with_tail(gates_passed(), {"audit:denied"}));
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kImportAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].type == "OutboundPack");
        CHECK(h.audit[0].id == "new");
        const auto prefix = "cid=" + cid_of(*res) + " ";
        if (c.detail.empty())
            CHECK(h.audit[0].detail.rfind(prefix + "reason=invalid_pack pack_fault=unknown_key",
                                          0) == 0);
        else
            CHECK(h.audit[0].detail == prefix + c.detail);
        if (c.reason == "digest_mismatch") {
            CHECK(error.at("message").get<std::string>().find(d) != std::string::npos);
            CHECK(error.at("message").get<std::string>().find(digest_of(good + " ")) !=
                  std::string::npos);
        }
        check_no_file(h, *res);
        CHECK(res->body.find("zzmarkerkey") == std::string::npos);
        CHECK(h.audit[0].detail.find("zzmarkerkey") == std::string::npos);
        if (c.label == "not a pack") {
            // The parser gave no place: the message does not say "at" with nothing after it.
            const auto message = error.at("message").get<std::string>();
            CHECK(message.find(" at ") == std::string::npos);
            CHECK(message.find("(json:malformed)") != std::string::npos);
        }
    }
}

TEST_CASE("outbound pack import: the two accepted content types, with parameters and any case",
          "[outbound_pack_routes][import]") {
    // Catches: a type check that refuses a parameter or a capital letter, or takes a longer word.
    const auto body = import_text();
    for (const char* type :
         {"application/octet-stream", "application/json", "application/json; charset=utf-8",
          "Application/Octet-Stream", "APPLICATION/JSON;charset=utf-8"}) {
        INFO(type);
        Harness h;
        h.start();
        CHECK(h.post(Harness::query_for(body), body, type)->status == 201);
    }
    for (const char* type : {"application/jsonx", "application/json5", "application/octet-streams",
                             "xapplication/json"}) {
        INFO(type);
        Harness h;
        h.start();
        CHECK(h.post(Harness::query_for(body), body, type)->status == 415);
        CHECK(h.imports_made() == 0);
    }
}

TEST_CASE("outbound pack import: the file's size is exact at 256 KiB",
          "[outbound_pack_routes][import]") {
    // Catches: a limit off by one in the handler, and a file at the limit that is refused.
    const auto base = import_text();
    auto exact = base;
    exact.append(ob::kMaxImportBytes - exact.size(), '\n');
    REQUIRE(exact.size() == ob::kMaxImportBytes);
    Harness h;
    h.start();
    CHECK(h.post(Harness::query_for(exact), exact)->status == 201);
    REQUIRE(h.imports.size() == 1);
    CHECK(h.imports[0].bytes.size() == ob::kMaxImportBytes);
    auto over = exact;
    over.push_back('\n');
    const auto res = h.post(Harness::query_for(over), over);
    CHECK(res->status == 413);
    CHECK(error_of(*res).at("reason") == "too_large");
    CHECK(h.imports_made() == 1); // the one above
}

TEST_CASE("outbound pack import: a caller that may not import is refused in its own way, before "
          "anything is read",
          "[outbound_pack_routes][import]") {
    // Catches: a credential class that reaches the permission gate or the checks, a refusal with
    // another status or audit reason, and a refusal that calls the store.
    const auto body = import_text();
    const auto query = Harness::query_for(body);
    SECTION("not signed in") {
        Harness h;
        h.authenticated = false;
        h.start();
        CHECK(h.post(query, body)->status == 401);
        CHECK(h.events == std::vector<std::string>{"auth"});
        CHECK(h.audit.empty());
    }
    SECTION("a service-scoped token") {
        Harness h;
        h.scope_service = "printers";
        h.start();
        const auto res = h.post(query, body);
        CHECK(res->status == 403);
        CHECK(h.events == std::vector<std::string>{"auth", "audit:denied"});
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == kImportAction);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].id == "new");
        CHECK(h.audit[0].detail.find("service-scoped token blocked from importing") == 0);
        CHECK(h.scope_counts == std::vector<std::string>{"unspecified"});
        CHECK(h.imports_made() == 0);
        check_no_file(h, *res);
    }
    SECTION("an engine account") {
        // The handler's own second defence. A running server refuses an engine earlier, in the
        // central stage, with an `mfa.step_up.required` row (the case on the real stage below),
        // so it never writes this row.
        Harness h;
        h.principal_kind = "engine";
        h.start();
        CHECK(h.post(query, body)->status == 403);
        CHECK(h.events == std::vector<std::string>{"auth", "audit:denied"});
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail == "engine_session_denied");
        CHECK(h.imports_made() == 0);
    }
    SECTION("an engine token source") {
        Harness h;
        h.auth_source = "engine_token";
        h.start();
        CHECK(h.post(query, body)->status == 403);
        CHECK(h.audit.size() == 1);
        CHECK(h.imports_made() == 0);
    }
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        SECTION("an MCP token of tier " + tier) {
            Harness h;
            h.mcp_tier = tier;
            h.auth_source = "mcp_token";
            h.start();
            const auto res = h.post(query, body);
            CHECK(res->status == 403);
            CHECK(res->body.find("no MCP tool does") != std::string::npos);
            // The message does not say that a person is needed: an administrator's plain API
            // token imports, and a program can hold one.
            CHECK(res->body.find("plain API token can") != std::string::npos);
            CHECK(res->body.find("person") == std::string::npos);
            CHECK(h.events == std::vector<std::string>{"auth", "audit:denied"});
            REQUIRE(h.audit.size() == 1);
            CHECK(h.audit[0].detail == detail::mcp_token_denial_audit_detail("admin", tier));
            CHECK(h.audit[0].id == "new");
            CHECK(h.imports_made() == 0);
        }
    }
    SECTION("no OutboundPack:Write") {
        Harness h;
        h.allowed = false;
        h.start();
        CHECK(h.post(query, body)->status == 403);
        CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Write"});
        CHECK(h.imports_made() == 0);
    }
}

TEST_CASE("outbound pack import: a caller who is not an administrator is refused, and when the "
          "decision cannot be made that is a 503",
          "[outbound_pack_routes][import]") {
    // Catches: the securable taken as enough, a refusal without its reason, an unavailable
    // decision answered as a refusal or as a pass, and a row that names another reason.
    const auto body = import_text();
    using O = revocation_source::AdminDecision::Outcome;
    SECTION("denied") {
        Harness h;
        h.admin_script = {O::kDenied};
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == 403);
        CHECK(error_of(*res).at("reason") == "not_administrator");
        // The refusal says what the caller needs: the role granted to the account itself.
        const auto remediation = error_of(*res).at("remediation").get<std::string>();
        CHECK(remediation.find("Administrator role granted to it directly") != std::string::npos);
        CHECK(remediation.find("not through a group") != std::string::npos);
        CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Write", "admin:write",
                                                   "audit:denied"});
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail == "not an administrator");
        CHECK(h.imports_made() == 0);
    }
    SECTION("unavailable") {
        Harness h;
        h.admin_script = {O::kUnavailable};
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == 503);
        CHECK(error_of(*res).at("reason") == "administrator_unavailable");
        CHECK(error_of(*res).at("retry_after_ms") == 5000);
        check_stored_nothing(*res);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail == "role table unreadable");
        CHECK(h.imports_made() == 0);
    }
}

TEST_CASE("outbound pack import: a cross-site cookie write and a stale MFA proof store nothing",
          "[outbound_pack_routes][import]") {
    // Catches: the same-site rule or the step-up missing, or run after the checks.
    const auto body = import_text();
    SECTION("cross-site") {
        Harness h;
        h.auth_source = "local";
        h.start();
        const auto res =
            h.post(Harness::query_for(body), body, "application/octet-stream",
                   {{"Host", "yuzu.example.com"}, {"Origin", "https://evil.example.com"}});
        CHECK(res->status == 403);
        CHECK(h.events == std::vector<std::string>{"auth", "perm:OutboundPack:Write", "admin:write",
                                                   "same_site", "audit:denied"});
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == "csrf.denied");
        CHECK(h.imports_made() == 0);
    }
    SECTION("a cookie session that names this site is admitted") {
        Harness h;
        h.auth_source = "local";
        h.start();
        CHECK(h.post(Harness::query_for(body), body, "application/octet-stream",
                     {{"Host", "yuzu.example.com"}, {"Origin", "https://yuzu.example.com"}})
                  ->status == 201);
    }
    SECTION("stale MFA") {
        Harness h;
        h.step_up_ok = false;
        h.start();
        CHECK(h.post(Harness::query_for(body), body)->status == 401);
        CHECK(h.events == gates_passed());
        CHECK(h.audit.empty());
        CHECK(h.imports_made() == 0);
    }
}

TEST_CASE("outbound pack import: an administrator demoted between the two checks stores nothing",
          "[outbound_pack_routes][import]") {
    // Catches: the second administrator check missing, or run after the attempted row or the
    // store.
    const auto body = import_text();
    using O = revocation_source::AdminDecision::Outcome;
    for (const auto second : {O::kDenied, O::kUnavailable}) {
        Harness h;
        h.admin_script = {O::kAdmin, second};
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == (second == O::kDenied ? 403 : 503));
        CHECK(error_of(*res).at("reason") ==
              (second == O::kDenied ? "not_administrator" : "administrator_unavailable"));
        if (second == O::kUnavailable)
            check_stored_nothing(*res);
        CHECK(h.events == with_tail(gates_passed(), {"admin:write", "audit:denied"}));
        CHECK(h.results() == std::vector<std::string>{"denied"}); // no attempted row
        CHECK(h.imports_made() == 0);
        CHECK(h.admin_calls == 2);
    }
}

TEST_CASE("outbound pack import: a lost attempted row is a 503 and the store is not called",
          "[outbound_pack_routes][import]") {
    // Catches: "no audit row, no write" broken, and a 503 that is not marked as an audit failure.
    const auto body = import_text();
    Harness h;
    h.audit_fails = {"attempted"};
    h.start();
    const auto res = h.post(Harness::query_for(body), body);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(error_of(*res).at("retry_after_ms") == 5000);
    check_stored_nothing(*res);
    CHECK_FALSE(error_of(*res).contains("reason"));
    CHECK(h.imports_made() == 0);
    CHECK(h.events == with_tail(gates_passed(), {"admin:write", "audit:attempted"}));
    CHECK(h.audit.empty());
    check_no_file(h, *res);
}

TEST_CASE("outbound pack import: a lost refusal row keeps the refusal and marks the answer",
          "[outbound_pack_routes][import]") {
    // Catches: a refusal turned into another answer because its row was lost.
    const auto body = import_text();
    Harness h;
    h.audit_fails = {"denied"};
    h.start();
    const auto res = h.post("origin=o", body);
    CHECK(res->status == 400);
    CHECK(error_of(*res).at("reason") == "invalid_sha256");
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(h.imports_made() == 0);
}

TEST_CASE("outbound pack import: each answer of the store is its status, its reason and its row",
          "[outbound_pack_routes][import]") {
    // Catches: a store answer shown as another status, a retry hint on a refusal that retrying
    // cannot change, a caller's fault audited as a failure or the reverse, and a digest missing
    // from a clash.
    const auto body = import_text();
    const auto stored = std::string(64, 'c');
    struct Row {
        ob::PackImportFault fault;
        int status;
        const char* reason;
        bool retry;
        const char* result;
        std::string detail;
    };
    const std::vector<Row> rows{
        {{ob::PackImportError::VersionExists, {}, {}, stored, {}, {}},
         409,
         "version_exists",
         false,
         "denied",
         "reason=version_exists stored_digest=" + stored},
        {{ob::PackImportError::PackLimit}, 409, "pack_limit", false, "denied", "reason=pack_limit"},
        {{ob::PackImportError::NameReserved},
         400,
         "name_reserved",
         false,
         "denied",
         "reason=name_reserved"},
        {{ob::PackImportError::Damaged}, 500, "damaged", false, "failure", "reason=damaged"},
        {{ob::PackImportError::StoreUnavailable},
         503,
         "store_unavailable",
         true,
         "failure",
         "reason=store_unavailable outcome=nothing_stored"},
        {{ob::PackImportError::CheckFailed},
         503,
         "check_failed",
         true,
         "failure",
         "reason=check_failed outcome=nothing_stored"},
        {{ob::PackImportError::OutcomeUnknown},
         503,
         "outcome_unknown",
         true,
         "failure",
         "reason=outcome_unknown outcome=unknown"},
    };
    for (const auto& row : rows) {
        INFO(row.reason);
        Harness h;
        h.import_fault = row.fault;
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == row.status);
        const auto error = error_of(*res);
        CHECK(error.at("reason") == row.reason);
        if (row.retry)
            CHECK(error.at("retry_after_ms") == 5000);
        else
            CHECK(error.at("retry_after_ms").is_null());
        auto expected = with_tail(gates_passed(), {"admin:write", "audit:attempted", "import"});
        expected.push_back(std::string{"audit:"} + row.result);
        CHECK(h.events == expected);
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[0].result == "attempted");
        CHECK(h.audit[1].result == row.result);
        CHECK(h.audit[1].id == "new");
        CHECK(h.audit[1].detail == "cid=" + cid_of(*res) + " " + row.detail);
        if (row.fault.code == ob::PackImportError::VersionExists)
            CHECK(error.at("message").get<std::string>().find(stored) != std::string::npos);
        if (row.fault.code == ob::PackImportError::StoreUnavailable ||
            row.fault.code == ob::PackImportError::CheckFailed)
            check_stored_nothing(*res);
        if (row.fault.code == ob::PackImportError::OutcomeUnknown)
            CHECK(error.at("remediation").get<std::string>().find("send the same file again") !=
                  std::string::npos);
        if (row.fault.code == ob::PackImportError::PackLimit)
            CHECK(error.at("remediation")
                      .get<std::string>()
                      .find("nothing in this server removes an imported version") !=
                  std::string::npos);
        check_no_file(h, *res);
    }
}

TEST_CASE("outbound pack import: a store that raises is an unknown outcome, and says nothing of it",
          "[outbound_pack_routes][import]") {
    // Catches: an exception that leaves the attempted row without a result, or that carries its
    // text into an answer or a row.
    const auto body = import_text();
    Harness h;
    h.import_throws = true;
    h.start();
    const auto res = h.post(Harness::query_for(body), body);
    CHECK(res->status == 503);
    CHECK(error_of(*res).at("reason") == "outcome_unknown");
    CHECK(h.results() == std::vector<std::string>{"attempted", "failure"});
    check_no_file(h, *res);
}

TEST_CASE("outbound pack import: a lost result row keeps the 2xx and says so",
          "[outbound_pack_routes][import]") {
    // Catches: a stored pack answered as a failure because its row was lost, and a lost row that
    // is not reported in the header and the data.
    const auto body = import_text();
    for (const bool before : {false, true}) {
        INFO(before);
        Harness h;
        h.already_stored = before;
        h.audit_fails = {"success"};
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == (before ? 200 : 201));
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(data_of(*res).at("audit_persisted") == false);
        CHECK(h.results() == std::vector<std::string>{"attempted"});
        CHECK(h.imports_made() == 1);
    }
}

TEST_CASE("outbound pack import: an unwired import seam answers 503 on the POST alone",
          "[outbound_pack_routes][import]") {
    // Catches: a wiring fault that takes the reads down, or a POST that runs without a seam.
    const auto body = import_text();
    for (const char* which : {"import", "audit", "admin"}) {
        INFO(which);
        Harness h;
        h.wire_import = std::string{which} != "import";
        h.wire_audit = std::string{which} != "audit";
        h.wire_admin = std::string{which} != "admin";
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == 503);
        check_private(*res);
        check_stored_nothing(*res);
        CHECK_FALSE(error_of(*res).contains("reason"));
        CHECK(h.events.empty()); // not even a gate ran
        CHECK(h.imports_made() == 0);
        // The reads need none of the three.
        CHECK(h.get()->status == 200);
        CHECK(h.get("/7")->status == 200);
        CHECK(h.get("/7/content")->status == 200);
    }
}

namespace {

/// The real gates over a real RBAC store and API token store: one administrator "minter" and one
/// plain user "viewer". With `rbac_on` the Administrator role is assigned to the minter.
struct RealGates {
    yuzu::test::RbacStorePg rbac_bundle; // SKIPs the TEST_CASE without Postgres
    RbacStore& rbac = *rbac_bundle;
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    yuzu::test::ApiTokenStorePg api_tokens;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    std::unique_ptr<AuthRoutes> ar;

    explicit RealGates(bool rbac_on) {
        REQUIRE(rbac.is_open());
        rbac.set_rbac_enabled(rbac_on);
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
        REQUIRE(auth_mgr.upsert_user("viewer", "correct-horse-battery-staple", auth::Role::user));
        if (rbac_on)
            REQUIRE(rbac.assign_role({"user", "minter", "Administrator"}).has_value());
        ar = std::make_unique<AuthRoutes>(cfg, auth_mgr, &rbac, api_tokens.get(),
                                          /*audit_store=*/nullptr, /*mgmt_group_store=*/nullptr,
                                          /*tag_store=*/nullptr, /*analytics_store=*/nullptr,
                                          oidc_mu, oidc_provider);
    }

    /// The Authorization header of a token minted by "minter"; empty scope = not service-scoped.
    std::string bearer(const std::string& scope_service) {
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
        const auto raw =
            api_tokens->create_token("outbound-pack-test", "minter", now + 3600, scope_service, "");
        REQUIRE(raw.has_value());
        return "Bearer " + *raw;
    }

    /// The Cookie header of a fresh local session of `user` with the given legacy role.
    std::string cookie(const std::string& user, auth::Role role) {
        return "yuzu_session=" +
               auth_mgr.create_local_session_for_test(user, role, /*mfa_verified=*/true);
    }
};

/// The routes of `h` over the real gates of `gates`.
void use_real_gates(Harness& h, RealGates& gates) {
    OutboundPackRoutes::Deps deps;
    deps.auth_fn = [&gates, &h](const httplib::Request& req, httplib::Response& res) {
        h.events.push_back("auth");
        return gates.ar->require_auth(req, res);
    };
    deps.perm_fn = [&gates, &h](const httplib::Request& req, httplib::Response& res,
                                const std::string& type, const std::string& op) {
        h.events.push_back("perm:" + type + ":" + op);
        return gates.ar->require_permission(req, res, type, op);
    };
    deps.reads.list = [&h]() -> std::expected<ob::StoredPackList, ob::PackReadError> {
        h.events.push_back("list");
        ob::StoredPackList list{};
        list.total = 0;
        return list;
    };
    deps.reads.get = [&h](std::int64_t id) -> std::expected<ob::StoredPack, ob::PackReadError> {
        h.events.push_back("get:" + std::to_string(id));
        return h.packs.front();
    };
    h.routes.register_routes(h.sink, std::move(deps));
}

} // namespace

TEST_CASE("outbound pack routes[pg]: the real gates refuse a service-scoped token on every route",
          "[pg][outbound_pack_routes][service_scope]") {
    RealGates gates{/*rbac_on=*/true};
    // The service-scoped ceiling holds the grant, so what refuses is the default deny of a
    // service-scoped token, not a missing permission.
    REQUIRE(
        gates.rbac.set_permission({"ITServiceOwner", "OutboundPack", "Read", "allow"}).has_value());
    Harness h;
    use_real_gates(h, gates);
    const std::string plain = gates.bearer("");
    const std::string scoped = gates.bearer("printers");

    // Control: the same minter's unscoped token is admitted by the same gates.
    h.sink.default_headers = {{"Authorization", plain}};
    for (const char* suffix : {"", "/1", "/1/content"}) {
        INFO(suffix);
        CHECK(h.get(suffix)->status == 200);
    }
    h.events.clear();

    h.sink.default_headers = {{"Authorization", scoped}};
    for (const char* suffix : {"", "/1", "/1/content"}) {
        INFO(suffix);
        const auto res = h.get(suffix);
        INFO(res->body);
        CHECK(res->status == 403);
        CHECK(res->body.find("global-safe allow-list") != std::string::npos);
        CHECK(res->body.find("sample_api") == std::string::npos);
    }
    CHECK(h.reads() == 0);
}

TEST_CASE("outbound pack routes[pg]: with RBAC off a non-administrator is refused by the floor",
          "[pg][outbound_pack_routes][floor]") {
    RealGates gates{/*rbac_on=*/false};
    REQUIRE(topology_floor_applies("OutboundPack", "Read"));
    Harness h;
    use_real_gates(h, gates);
    for (const char* suffix : {"", "/1", "/1/content"}) {
        INFO(suffix);
        h.events.clear();
        h.sink.default_headers = {{"Cookie", gates.cookie("viewer", auth::Role::user)}};
        const auto refused = h.get(suffix);
        INFO(refused->body);
        CHECK(refused->status == 403);
        CHECK(h.reads() == 0);

        h.sink.default_headers = {{"Cookie", gates.cookie("minter", auth::Role::admin)}};
        CHECK(h.get(suffix)->status == 200);
    }
}

TEST_CASE("outbound pack routes[pg]: with RBAC on a user without the grant is refused and nothing "
          "is read",
          "[pg][outbound_pack_routes][rbac]") {
    // Catches: a route that reads before the permission is decided, or that admits a caller whose
    // role holds no OutboundPack:Read. The control is the administrator the gates assigned.
    RealGates gates{/*rbac_on=*/true};
    Harness h;
    use_real_gates(h, gates);
    for (const char* suffix : {"", "/1", "/1/content"}) {
        INFO(suffix);
        h.events.clear();
        h.sink.default_headers = {{"Cookie", gates.cookie("viewer", auth::Role::user)}};
        const auto refused = h.get(suffix);
        INFO(refused->body);
        CHECK(refused->status == 403);
        CHECK(refused->body.find("sample_api") == std::string::npos);
        CHECK(h.reads() == 0);

        h.sink.default_headers = {{"Cookie", gates.cookie("minter", auth::Role::admin)}};
        CHECK(h.get(suffix)->status == 200);
    }
}

namespace {

constexpr const char* kSameSite = "yuzu.test";

/// The import route over the real administrator decision (`decide_admin`), with every other seam
/// a recording fake; the caller is whoever the RbacRoleHarness's session fields say.
struct AdminFx {
    RbacRoleHarness h;
    OutboundPackRoutes routes;
    int imports{0};
    std::vector<std::string> scope_counts;
    /// The role the session itself carries. An elevated session carries the role it is elevated
    /// to, whatever the account holds, so a test sets it apart from the account's stored role.
    auth::Role session_role{auth::Role::user};
    /// When set, the import goes to this real store instead of the recording fake.
    std::unique_ptr<ob::OutboundPackStore> store;

    AdminFx() {
        OutboundPackRoutes::Deps d;
        d.auth_fn = [this](const httplib::Request&,
                           httplib::Response&) -> std::optional<auth::Session> {
            if (!h.auth_enabled)
                return std::nullopt;
            return session();
        };
        d.perm_fn = [](const httplib::Request&, httplib::Response&, const std::string&,
                       const std::string&) {
            return true; // the securable alone admits every caller here
        };
        d.audit_fn = [this](const httplib::Request&, const std::string& action,
                            const std::string& result, const std::string& type,
                            const std::string& id, const std::string& detail) {
            h.audit_log.push_back({action, result, id, detail, type});
            return h.audit_persists(result);
        };
        d.admin_fn = [this](const auth::Session& who, bool is_write) {
            return revocation_source::decide_admin(who, h.auth_db.get(), h.rbac.get(),
                                                   RbacAdminSurface::kRest, is_write);
        };
        d.write_gate = WriteGate{
            [this](const httplib::Request&) -> std::optional<auth::Session> { return session(); },
            {}};
        d.service_scope_denied_fn = [this](const std::string& permission) {
            scope_counts.push_back(permission);
        };
        d.reads.list = []() -> std::expected<ob::StoredPackList, ob::PackReadError> {
            return ob::StoredPackList{};
        };
        d.reads.get = [](std::int64_t) -> std::expected<ob::StoredPack, ob::PackReadError> {
            return std::unexpected(ob::PackReadError::NotFound);
        };
        d.import_fn = [this](const ob::CheckedPackImport& checked, const std::string& account)
            -> std::expected<ob::PackImportResult, ob::PackImportFault> {
            ++imports;
            if (store)
                return store->import_pack(checked, account, "test-build");
            return ob::PackImportResult{
                ob::StoredPackSummary{1, "imported", checked.pack.name(), 3, 1,
                                      static_cast<std::int64_t>(ob::kOutboundRegistryVersion),
                                      digest_of(std::string{checked.bytes}),
                                      static_cast<std::int64_t>(checked.bytes.size()), 1,
                                      checked.origin, account, "build", "2027-01-01T08:30:00Z"},
                false};
        };
        routes.register_routes(h.sink, std::move(d));
    }

    [[nodiscard]] auth::Session session() const {
        auth::Session s;
        s.username = h.session_user;
        s.token_scope_service = h.session_token_scope_service;
        s.principal_kind = h.session_principal_kind;
        s.auth_source = h.session_auth_source;
        s.mcp_tier = h.rest_session_mcp_tier;
        s.role = session_role;
        return s;
    }

    /// The import of the file `body`.
    std::unique_ptr<httplib::Response> import_body(const std::string& body) {
        auto res = h.sink.dispatch("POST", kBase + ("?" + Harness::query_for(body)), body,
                                   "application/octet-stream");
        REQUIRE(res);
        return res;
    }

    std::unique_ptr<httplib::Response> import_pack() { return import_body(import_text()); }

    /// Stores over the real pack store, in the ephemeral database of the harness.
    void use_real_store() {
        store = std::make_unique<ob::OutboundPackStore>(h.auth_db.pool());
        REQUIRE(store->is_open());
    }

    [[nodiscard]] std::vector<std::string> results() const {
        std::vector<std::string> out;
        for (const auto& row : h.audit_log)
            out.push_back(row.result);
        return out;
    }
};

} // namespace

TEST_CASE("outbound pack import[pg]: a custom role that holds OutboundPack:Write is refused by "
          "the real administrator decision",
          "[pg][outbound_pack_routes][import][admin]") {
    // Catches: the securable taken as enough. The permission gate here admits every caller, so
    // only the administrator decision can refuse. The control is the same account once it also
    // holds the Administrator role.
    AdminFx fx;
    REQUIRE(
        fx.h.auth_db->upsert_user(fx.h.session_user, "hash", "salt", auth::Role::user).has_value());
    REQUIRE(fx.h.rbac->create_role({"PackCustom", "d", false, 0}).has_value());
    REQUIRE(
        fx.h.rbac->set_permission({"PackCustom", "OutboundPack", "Write", "allow"}).has_value());
    REQUIRE(fx.h.rbac->set_permission({"PackCustom", "OutboundPack", "Read", "allow"}).has_value());
    REQUIRE(fx.h.rbac->assign_role({"user", fx.h.session_user, "PackCustom"}).has_value());
    fx.h.rbac->set_rbac_enabled(true);
    // The premise: the securable alone would admit this caller.
    REQUIRE(fx.h.rbac->role_permission_allowed_checked("PackCustom", "OutboundPack", "Write")
                .value_or(false));

    const auto refused = fx.import_pack();
    CHECK(refused->status == 403);
    CHECK(json::parse(refused->body).at("error").at("reason") == "not_administrator");
    CHECK(fx.imports == 0);
    REQUIRE(fx.h.audit_log.size() == 1);
    CHECK(fx.h.audit_log[0].result == "denied");
    CHECK(fx.h.audit_log[0].detail == std::string{kRbacAdminGateDeniedAuditReason});

    REQUIRE(fx.h.rbac->assign_role({"user", fx.h.session_user, "Administrator"}).has_value());
    fx.h.audit_log.clear();
    CHECK(fx.import_pack()->status == 201);
    CHECK(fx.imports == 1);
    CHECK(fx.results() == std::vector<std::string>{"attempted", "success"});
}

TEST_CASE("outbound pack import[pg]: with RBAC off a plain user is refused and an administrator "
          "imports",
          "[pg][outbound_pack_routes][import][admin]") {
    AdminFx fx;
    REQUIRE(
        fx.h.auth_db->upsert_user(fx.h.session_user, "hash", "salt", auth::Role::user).has_value());
    const auto refused = fx.import_pack();
    CHECK(refused->status == 403);
    CHECK(fx.imports == 0);
    REQUIRE(fx.h.audit_log.size() == 1);
    CHECK(fx.h.audit_log[0].result == "denied");

    REQUIRE(fx.h.rbac->set_local_role(fx.h.session_user, auth::Role::admin).kind ==
            LocalRoleChangeResult::Kind::kChanged);
    fx.h.audit_log.clear();
    CHECK(fx.import_pack()->status == 201);
    CHECK(fx.imports == 1);
}

TEST_CASE("outbound pack import[pg]: a service-scoped token and an MCP-tier bearer are refused "
          "even when they belong to an administrator",
          "[pg][outbound_pack_routes][import][admin]") {
    AdminFx fx;
    fx.h.make_caller_admin(/*rbac_on=*/false);
    REQUIRE(fx.import_pack()->status == 201); // the control: this caller may import
    fx.h.audit_log.clear();
    fx.imports = 0;

    fx.h.session_token_scope_service = "payments";
    CHECK(fx.import_pack()->status == 403);
    CHECK(fx.scope_counts == std::vector<std::string>{"unspecified"});
    fx.h.session_token_scope_service.clear();
    for (const char* tier : {"readonly", "operator", "supervised"}) {
        INFO(tier);
        fx.h.rest_session_mcp_tier = tier;
        CHECK(fx.import_pack()->status == 403);
    }
    CHECK(fx.imports == 0);
    for (const auto& row : fx.h.audit_log)
        CHECK(row.result == "denied");
    CHECK(fx.h.audit_log.size() == 4);
}

TEST_CASE("outbound pack import[pg]: a group-held grant, a SAML session, an OIDC account that is "
          "not an administrator and an elevated session are refused by the real decision",
          "[pg][outbound_pack_routes][import][admin]") {
    // Catches: an administrator found through a group, a single sign-on session taken for a local
    // account, and a session's elevated role taken for the account's own. The permission gate
    // here admits every caller, so only the administrator decision refuses. Each section ends with
    // the refusal's one `denied` row and no call to the store.
    const auto refused = [](AdminFx& fx) {
        const auto res = fx.import_pack();
        CHECK(res->status == 403);
        CHECK(json::parse(res->body).at("error").at("reason") == "not_administrator");
        CHECK(fx.imports == 0);
        CHECK(fx.results() == std::vector<std::string>{"denied"});
    };
    SECTION("an account that holds Administrator only through a group") {
        AdminFx fx;
        fx.h.session_user = "groupmember";
        REQUIRE(
            fx.h.auth_db->upsert_user("groupmember", "hash", "salt", auth::Role::user).has_value());
        REQUIRE(
            fx.h.rbac->create_group({.name = "pack-admins", .description = "d", .source = "local"})
                .has_value());
        REQUIRE(fx.h.rbac->add_group_member("pack-admins", "groupmember").has_value());
        REQUIRE(fx.h.rbac->assign_role({"group", "pack-admins", "Administrator"}).has_value());
        REQUIRE(fx.h.rbac->set_rbac_enabled(true).has_value());
        refused(fx);
        CHECK(fx.h.audit_log[0].detail == std::string{kRbacAdminGateDeniedAuditReason});
    }
    SECTION("a SAML session with the grant but no sign-in account") {
        AdminFx fx;
        const std::string saml = "saml:https://idp.example.test/entity#alice@example.test";
        fx.h.session_user = saml;
        fx.h.session_auth_source = "saml";
        REQUIRE(fx.h.rbac->set_rbac_enabled(true).has_value());
        REQUIRE(fx.h.rbac->assign_role({"user", saml, "Administrator"}).has_value());
        refused(fx);
        // The grant is found; the regime check is what refuses it.
        CHECK(fx.h.audit_log[0].detail != std::string{kRbacAdminGateDeniedAuditReason});
        CHECK(fx.h.audit_log[0].detail.find("regime") != std::string::npos);
    }
    SECTION("an OIDC account whose stored role is not administrator, with RBAC off") {
        AdminFx fx;
        const std::string oidc = "oidc:https://idp.example.test#sub-9";
        fx.h.session_user = oidc;
        fx.h.session_auth_source = "oidc";
        REQUIRE(fx.h.seed_sso_row(oidc));
        refused(fx);
        CHECK(fx.h.audit_log[0].detail == std::string{kRbacAdminGateDeniedAuditReason});
    }
    SECTION("an elevated session of an account that is not an administrator") {
        AdminFx fx;
        REQUIRE(fx.h.auth_db->upsert_user(fx.h.session_user, "hash", "salt", auth::Role::user)
                    .has_value());
        fx.session_role = auth::Role::admin; // what an elevation makes the session carry
        refused(fx);
        CHECK(fx.h.audit_log[0].detail == std::string{kRbacAdminGateDeniedAuditReason});
        // The control: once the account itself is an administrator, the same session imports.
        REQUIRE(fx.h.rbac->set_local_role(fx.h.session_user, auth::Role::admin).kind ==
                LocalRoleChangeResult::Kind::kChanged);
        fx.h.audit_log.clear();
        CHECK(fx.import_pack()->status == 201);
    }
}

TEST_CASE("outbound pack import[pg]: over the real store a new file is 201, the same file again is "
          "200 with the same id, and the same version with other bytes is 409",
          "[pg][outbound_pack_routes][import][store]") {
    // Catches: a route and a store that agree only with each other's fakes. The second request is
    // the one a client sends when the answer to the first was lost: it must answer the stored
    // version, with the first importer, and add no row.
    AdminFx fx;
    fx.h.make_caller_admin(/*rbac_on=*/false);
    fx.use_real_store();
    const auto body = import_text("custom_real", 3);

    const auto first = fx.import_body(body);
    REQUIRE(first->status == 201);
    const auto created = json::parse(first->body).at("data");
    const auto id = created.at("id").get<std::int64_t>();
    CHECK(first->get_header_value("Location") == "/api/v1/outbound/packs/" + std::to_string(id));
    CHECK(created.at("already_stored") == false);
    CHECK(created.at("recorded_by") == fx.h.session_user);
    CHECK(created.at("digest") == digest_of(body));
    CHECK(created.at("source_note") == "imported, not checked by Yuzu");

    const auto again = fx.import_body(body);
    REQUIRE(again->status == 200);
    const auto known = json::parse(again->body).at("data");
    CHECK(known.at("id").get<std::int64_t>() == id);
    CHECK(known.at("already_stored") == true);
    CHECK(known.at("recorded_by") == fx.h.session_user);
    CHECK_FALSE(again->has_header("Location"));
    const auto listed = fx.store->list();
    REQUIRE(listed.has_value());
    CHECK(listed->total == 1);

    const auto other = fx.import_body(body + "\n");
    REQUIRE(other->status == 409);
    const auto clash = json::parse(other->body).at("error");
    CHECK(clash.at("reason") == "version_exists");
    CHECK(clash.at("message").get<std::string>().find(digest_of(body)) != std::string::npos);
    CHECK(fx.store->list()->total == 1);
    CHECK(fx.results() == std::vector<std::string>{"attempted", "success", "attempted", "success",
                                                   "attempted", "denied"});
}

TEST_CASE("outbound pack import[pg]: a held import lock answers 503 store_unavailable in about 3 "
          "seconds, says nothing was stored, and the same file is stored once the lock is free",
          "[pg][outbound_pack_routes][import][store]") {
    // Catches: a wait that is not ended by the import's own lock timeout, an answer without the
    // words every such 503 carries, and a refusal that is remembered. The lock is held by another
    // connection, as another server would hold it.
    AdminFx fx;
    fx.h.make_caller_admin(/*rbac_on=*/false);
    fx.use_real_store();
    pg::PgConn holder{PQconnectdb(fx.h.auth_db.dsn().c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    {
        pg::PgResult begin{PQexec(holder.get(), "BEGIN")};
        REQUIRE(begin.ok());
        pg::PgResult lock{PQexec(holder.get(), "SELECT pg_advisory_xact_lock(hashtextextended("
                                               "'outbound_pack_store:import', 0))")};
        REQUIRE(lock.ok());
    }
    const auto body = import_text("custom_locked", 1);
    const auto start = std::chrono::steady_clock::now();
    const auto res = fx.import_body(body);
    const auto took = std::chrono::steady_clock::now() - start;
    CHECK(res->status == 503);
    CHECK(took >= std::chrono::milliseconds(2500));
    CHECK(took < std::chrono::milliseconds(6000));
    const auto error = json::parse(res->body).at("error");
    CHECK(error.at("reason") == "store_unavailable");
    CHECK(error.at("retry_after_ms") == 5000);
    check_stored_nothing(*res);
    CHECK(fx.store->list()->total == 0);
    CHECK(fx.results() == std::vector<std::string>{"attempted", "failure"});

    {
        pg::PgResult done{PQexec(holder.get(), "COMMIT")};
        REQUIRE(done.ok());
    }
    fx.h.audit_log.clear();
    CHECK(fx.import_body(body)->status == 201);
}

TEST_CASE("outbound pack import: an engine session is refused by the real post-read stage, before "
          "the handler, with no outbound.pack.import row",
          "[outbound_pack_routes][import][stepup]") {
    // Catches: a route that is not in the step-up table, a table row that does not take an engine
    // principal out before any grant is read, and a text that puts an engine's refusal on the
    // import's own row. The stage is the production function, called with the route's own method
    // and pattern; a Handled answer means the handler is not run.
    const auto* row = step_up_policy_for("POST", kBase);
    REQUIRE(row != nullptr);
    CHECK(row->cls == StepUpClass::kRequired);
    CHECK(row->action_label == "POST /api/v1/outbound/packs");

    const auto body = import_text();
    httplib::Request req;
    req.method = "POST";
    req.path = kBase;
    req.matched_route = kBase;
    req.body = body;
    req.set_header("Content-Type", "application/octet-stream");
    httplib::Response res;

    auth::Session engine;
    engine.username = "engine:ci";
    engine.role = auth::Role::admin;
    engine.auth_source = "engine_token";
    engine.principal_kind = "engine";
    const StepUpSessionFn resolver = [&engine](const httplib::Request&) {
        return std::optional<auth::Session>{engine};
    };
    const MfaStatusFn mfa_status = [](const std::string&) {
        AuthDB::MfaStatus status;
        status.enrolled = true;
        status.factor_gen = 1;
        return std::expected<AuthDB::MfaStatus, AuthDBError>{status};
    };
    struct StageRow {
        std::string action, target, detail;
    };
    std::vector<StageRow> rows;
    const StepUpAuditFn audit = [&rows](const httplib::Request&, const std::string& action,
                                        const std::string&, const std::string&,
                                        const std::string& target, const std::string& detail) {
        rows.push_back({action, target, detail});
        return true;
    };
    yuzu::MetricsRegistry metrics;
    const StepUpChokepointDeps deps{.resolve_session = &resolver,
                                    .mfa_status = &mfa_status,
                                    .audit_fn = &audit,
                                    .metrics = &metrics,
                                    .window_secs = 300,
                                    .mfa_enforcement = "optional"};
    CHECK(yuzu::server::detail::run_post_read_stage(req, res, deps) ==
          httplib::Server::HandlerResponse::Handled);
    CHECK(res.status == 403);
    REQUIRE(rows.size() == 1);
    CHECK(rows[0].action == "mfa.step_up.required");
    CHECK(rows[0].target == "POST /api/v1/outbound/packs");
    CHECK(rows[0].detail.find("engine_principal_denied") != std::string::npos);
    for (const auto& r : rows)
        CHECK(r.action != kImportAction);
}

TEST_CASE("outbound pack import: the parser's refusal names its code and its place, or its code "
          "alone",
          "[outbound_pack_routes][import]") {
    // Catches: a message that says "at" with nothing after it.
    const auto body = import_text();
    for (const bool place : {true, false}) {
        INFO(place);
        Harness h;
        h.import_fault =
            ob::PackImportFault{ob::PackImportError::InvalidPack, {}, {}, {}, "definition:bad_id",
                                place ? "definitions[2].id" : ""};
        h.start();
        const auto res = h.post(Harness::query_for(body), body);
        CHECK(res->status == 400);
        const auto message = error_of(*res).at("message").get<std::string>();
        if (place) {
            CHECK(message.find("(definition:bad_id at definitions[2].id)") != std::string::npos);
        } else {
            CHECK(message.find("(definition:bad_id)") != std::string::npos);
            CHECK(message.find(" at ") == std::string::npos);
        }
        CHECK(error_of(*res).at("remediation").get<std::string>().find("place named") ==
              std::string::npos);
    }
}

TEST_CASE("outbound pack import[pg]: the real permission gate refuses a user without the Write "
          "and a service-scoped token",
          "[pg][outbound_pack_routes][import][rbac]") {
    // Catches: an import that reaches the store for a caller the real gates refuse, whatever the
    // RBAC state. The administrator decision here is the fake that admits everyone, so only the
    // real permission gate and the credential refusals can stop these calls.
    for (const bool rbac_on : {true, false}) {
        INFO("rbac " << rbac_on);
        RealGates gates{rbac_on};
        Harness h;
        h.real_gates = gates.ar.get();
        h.start();
        const auto body = import_text();
        const auto query = Harness::query_for(body);

        h.sink.default_headers = {{"Cookie", gates.cookie("viewer", auth::Role::user)},
                                  {"Host", kSameSite},
                                  {"Origin", std::string{"https://"} + kSameSite}};
        const auto viewer = h.post(query, body);
        INFO(viewer->body);
        CHECK(viewer->status == 403);
        CHECK(h.imports_made() == 0);

        h.sink.default_headers = {{"Cookie", gates.cookie("minter", auth::Role::admin)},
                                  {"Host", kSameSite},
                                  {"Origin", std::string{"https://"} + kSameSite}};
        const auto minter = h.post(query, body);
        INFO(minter->body);
        CHECK(minter->status == 201);
        CHECK(h.imports_made() == 1);

        h.sink.default_headers = {{"Authorization", gates.bearer("printers")}};
        const auto scoped = h.post(query, body);
        CHECK(scoped->status == 403);
        CHECK(h.imports_made() == 1);
        CHECK(h.audit.back().result == "denied");
        CHECK(h.audit.back().detail.find("service-scoped token blocked") == 0);

        h.sink.default_headers = {{"Authorization", gates.bearer("")}};
        CHECK(h.post(query, body)->status == 201);
        CHECK(h.imports_made() == 2);
    }
}
