/**
 * test_outbound_pack_routes.cpp -- /api/v1/outbound/packs over an in-process TestRouteSink (no
 * socket) and fake PackReads closures. The cases that need the real permission gates (a
 * service-scoped token, RBAC off) build them over Postgres and carry [pg].
 */
#include "outbound_pack_routes.hpp"

#include "auth_routes.hpp"
#include "authz_topology_floor.hpp"
#include "outbound_pack_admin.hpp"
#include "oidc_provider.hpp"
#include "outbound_registry.hpp"
#include "rbac_store.hpp"
#include "test_api_token_pg_helper.hpp"  // ApiTokenStorePg
#include "test_rbac_store_pg_helper.hpp" // RbacStorePg
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>
#include <yuzu/server/server.hpp> // Config

#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <string>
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
        routes.register_routes(sink, std::move(deps));
    }

    std::unique_ptr<httplib::Response> get(const std::string& suffix = {}) {
        auto res = sink.dispatch("GET", kBase + suffix);
        REQUIRE(res);
        return res;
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
    // The bytes are still served.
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

TEST_CASE("outbound pack routes: only GET is routed", "[outbound_pack_routes]") {
    Harness h;
    h.start();
    for (const char* method : {"POST", "PUT", "DELETE", "PATCH"})
        for (const char* suffix : {"", "/7", "/7/content"})
            CHECK_FALSE(h.sink.dispatch(method, kBase + std::string{suffix}, "{}"));
    CHECK(h.events.empty());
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
