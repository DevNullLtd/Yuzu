/**
 * test_outbound_connection_routes.cpp -- PR 1.4: /api/v1/outbound/connections over an in-process
 * TestRouteSink (no socket), a real Postgres store and a fake name lookup.
 */
#include "outbound_connection_routes.hpp"

#include "auth_routes.hpp"
#include "kek_op_lock.hpp"
#include "rbac_store.hpp"
#include "test_api_token_pg_helper.hpp" // ApiTokenStorePg
#include "outbound_connection_pg_support.hpp"
#include "outbound_credential_injection.hpp" // detail::append_base64 (leak scan)
#include "outbound_credential_trial.hpp"
#include "outbound_request_support.hpp" // the client key fixture
#include "fake_vendor/fake_vendor.hpp"
#include "outbound_transport.hpp"
#include "test_route_sink.hpp"

#include <catch2/catch_test_macros.hpp>
#include <nlohmann/json.hpp>
#include <yuzu/metrics.hpp>
#include <yuzu/server/server.hpp> // Config
#include <yuzu/server/auth.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <functional>
#include <expected>
#include <shared_mutex>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

using namespace yuzu::server;
using namespace yuzu::server::outbound;
using yuzu::server::test::TestRouteSink;
using json = nlohmann::json;

namespace {

constexpr const char* kBase = "/api/v1/outbound/connections";

struct AuditRow {
    std::string action, result, target_type, target_id, detail;
    [[nodiscard]] std::string line() const {
        return action + " " + result + " " + target_type + " " + target_id + " " + detail;
    }
};

namespace fv = yuzu::test::fake_vendor;

/// A write to a connection the vendor has closed must not kill the test process (the transport's
/// precondition).
const bool kSigpipeIgnored = [] {
    std::signal(SIGPIPE, SIG_IGN);
    return true;
}();

/// The transport config of the credential test: short plain-http calls to the loopback listener.
TransportConfig trial_transport_config(std::shared_ptr<const AddressRules> rules = {}) {
    TransportConfig c;
    c.address_rules = std::move(rules);
    c.connect_timeout = std::chrono::seconds(1);
    c.read_timeout = std::chrono::seconds(5);
    c.write_timeout = std::chrono::seconds(5);
    c.d_drain = std::chrono::milliseconds(250);
    c.tcp_nodelay = true;
    c.ca_cert_path = fv::shared_test_pki().ca_path;
    return c;
}

/// Every name resolves to the loopback listener.
net::LookupFn loopback_lookup() {
    return [](const std::string&) {
        return net::ResolveResult{net::ResolveStatus::kOk, {"127.0.0.1"}};
    };
}

/// A transport the test scripts for the credential test: it counts and records its calls, answers
/// with `handler`, and can hold every call until `release()`.
class ScriptedTransport final : public OutboundTransport {
public:
    std::function<SendResult(const PreparedRequest&)> handler;
    std::atomic<int> calls{0};
    std::atomic<bool> hold{false};
    std::atomic<bool> timed_out{false}; ///< a held call gave up waiting for release()

    SendResult send(const PreparedRequest& request, Deadline) override {
        {
            const std::lock_guard lock{mu_};
            bodies_.push_back(request.body);
            ++entered_;
        }
        ++calls;
        cv_.notify_all();
        if (hold) {
            std::unique_lock lock{mu_};
            if (!cv_.wait_for(lock, std::chrono::seconds(10), [&] { return open_; }))
                timed_out = true;
        }
        return handler(request);
    }
    /// True once `n` calls have arrived.
    [[nodiscard]] bool wait_entered(int n) {
        std::unique_lock lock{mu_};
        return cv_.wait_for(lock, std::chrono::seconds(10), [&] { return entered_ >= n; });
    }
    void release() {
        {
            const std::lock_guard lock{mu_};
            open_ = true;
        }
        cv_.notify_all();
    }
    [[nodiscard]] std::vector<std::string> bodies() {
        const std::lock_guard lock{mu_};
        return bodies_;
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    int entered_ = 0;
    bool open_ = false;
    std::vector<std::string> bodies_;
};

/// Opens the hold of a ScriptedTransport when it goes out of scope, so a test that stops early
/// never leaves a thread waiting.
struct ReleaseOnExit {
    ScriptedTransport& transport;
    ~ReleaseOnExit() { transport.release(); }
};

SendResult scripted_answer(int status, std::string body = {}) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = std::move(body);
    return r;
}

std::string token_body(std::string_view token) {
    return R"({"access_token":")" + std::string{token} +
           R"(","token_type":"Bearer","expires_in":1799})";
}

/// This server's own addresses as a test sets them. `rules()` borrows this object, so it must
/// outlive every call that reads them. `unknown` makes every read answer "could not be
/// determined"; `fail_on_read` (1 up) makes that one read do so.
struct OwnSet {
    std::vector<std::string> addresses;
    bool unknown{false};
    int fail_on_read{0};
    std::atomic<int> reads{0};
    [[nodiscard]] std::shared_ptr<const AddressRules> rules() {
        AddressRules r;
        r.own_addresses = [this]() -> std::optional<std::set<net::IpAddr>> {
            const int n = ++reads;
            if (unknown || n == fail_on_read)
                return std::nullopt;
            std::set<net::IpAddr> out;
            for (const auto& text : addresses)
                out.insert(*net::parse_ip_addr(text));
            return out;
        };
        return std::make_shared<const AddressRules>(std::move(r));
    }
};

struct Harness {
    yuzu::test::AdminStoreFixture pg;

    // The credential test. By default a trial over the real transport (no vendor listening), which
    // the gate cases never reach; a test that sends calls use_scripted() or use_vendor() first.
    bool wire_trial{true};
    std::unique_ptr<OutboundTransport> next_transport;
    ScriptedTransport* scripted{nullptr};
    std::optional<fv::ListenerOptions> vendor_options;
    std::unique_ptr<fv::Listener> vendor;
    std::unique_ptr<CredentialTrial> trial;
    std::atomic<std::int64_t> trial_ms{0}; ///< the trial's clock
    std::atomic<bool> trial_stopping{false};
    std::optional<std::chrono::milliseconds> trial_deadline;
    std::mutex mu; ///< guards audit, perm_calls and step_up_labels: a test may call from threads
    /// Runs once, inside the trial's open of the staged credential (after the attempted row). It
    /// may change the store; an error it returns is the answer of the open.
    std::function<std::optional<ConnectionError>()> before_open;

    // Session and gates.
    std::string mcp_tier;
    std::string auth_source{"api_token"};
    bool authenticated{true};
    std::optional<std::string> denied_op; // perm_fn refuses this operation
    bool step_up_ok{true};
    std::vector<std::string> perm_calls;
    std::vector<std::string> step_up_labels;

    std::vector<AuditRow> audit;
    std::set<std::string> audit_fails; // results whose row does not persist

    // Name lookup.
    std::shared_ptr<std::atomic<int>> lookups = std::make_shared<std::atomic<int>>(0);
    std::vector<std::string> answers{"93.184.216.34"};
    net::ResolveStatus answer_status{net::ResolveStatus::kOk};
    /// Answers for one looked-up name; any other name gets `answers`.
    std::map<std::string, std::vector<std::string>> answers_by_name;
    std::mutex looked_up_mutex;
    std::vector<std::string> looked_up; ///< every name asked for, in order

    bool wire_auth{true};
    bool wire_store{true};
    /// Where a write that names a client certificate loads its key. Null = not wired.
    const ClientIdentitySource* identities{nullptr};
    /// When set, the routes' auth, permission and same-site session come from these real gates
    /// instead of the fakes.
    AuthRoutes* real_gates{nullptr};
    int pool_size{kHostLookupPoolSize};
    /// The address rules of the host check and of the credential test's transport. Null = none.
    std::shared_ptr<const AddressRules> rules;

    OutboundConnectionRoutes routes;
    TestRouteSink sink; // after the route owner

    ScriptedTransport& use_scripted() {
        auto transport = std::make_unique<ScriptedTransport>();
        transport->handler = [](const PreparedRequest&) {
            return scripted_answer(200, token_body("scripted-token-1"));
        };
        scripted = transport.get();
        next_transport = std::move(transport);
        return *scripted;
    }
    void use_vendor(fv::ListenerOptions options) { vendor_options = std::move(options); }
    /// The port of the token endpoint a connection of this harness names.
    [[nodiscard]] int token_port() const { return vendor ? vendor->port() : 443; }

    void start() {
        OutboundConnectionRoutes::Deps deps;
        if (wire_trial) {
            std::unique_ptr<OutboundTransport> transport = std::move(next_transport);
            if (!transport)
                transport = std::make_unique<HttplibOutboundTransport>(
                    trial_transport_config(rules), loopback_lookup(),
                    std::make_shared<net::ResolverPool>());
            if (vendor_options) {
                vendor = std::make_unique<fv::Listener>(std::move(*vendor_options));
                REQUIRE(vendor->ok());
            }
            CredentialTrial::Config config;
            config.open =
                [this](std::int64_t id, std::int64_t revision,
                       std::int64_t next_revision) -> std::expected<OpenedNext, ConnectionError> {
                if (before_open) {
                    const auto hook = std::move(before_open);
                    before_open = nullptr;
                    if (const auto error = hook())
                        return std::unexpected(*error);
                }
                return pg.store->open_next(id, revision, next_revision);
            };
            config.transport = std::move(transport);
            config.stopping = [this] {
                return trial_stopping.load();
            };
            config.now = [this] {
                return CredentialTrial::Clock::time_point{} +
                       std::chrono::milliseconds{trial_ms.load()};
            };
            config.url_scheme = "http";
            config.policy = DestinationPolicy::legacy_delivery();
            config.deadline = trial_deadline;
            config.client_identities = identities;
            trial = std::make_unique<CredentialTrial>(std::move(config));
            deps.trial = trial.get();
        }
        if (wire_auth) {
            deps.auth_fn = [this](const httplib::Request&,
                                  httplib::Response& res) -> std::optional<auth::Session> {
                if (!authenticated) {
                    res.status = 401;
                    return std::nullopt;
                }
                return session();
            };
            deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                {
                    const std::lock_guard lock{mu};
                    perm_calls.push_back(type + ":" + op);
                }
                if (denied_op && *denied_op == op) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403,"message":"no"}})", "application/json");
                    return false;
                }
                return true;
            };
        }
        deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& type,
                               const std::string& id, const std::string& detail) {
            const std::lock_guard lock{mu};
            if (audit_fails.count(result))
                return false;
            audit.push_back({action, result, type, id, detail});
            return true;
        };
        deps.write_gate = WriteGate{
            [this](const httplib::Request&) -> std::optional<auth::Session> { return session(); },
            {}};
        deps.step_up_fn = [this](const httplib::Request&, httplib::Response& res,
                                 const auth::Session&, const std::string& label) {
            {
                const std::lock_guard lock{mu};
                step_up_labels.push_back(label);
            }
            if (!step_up_ok) {
                res.status = 401;
                return false;
            }
            return true;
        };
        if (wire_store) {
            deps.store = pg.store.get();
            deps.catalogue = &yuzu::test::admin_catalogue();
        }
        if (real_gates != nullptr) {
            deps.auth_fn = [this](const httplib::Request& req, httplib::Response& res) {
                return real_gates->require_auth(req, res);
            };
            deps.perm_fn = [this](const httplib::Request& req, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                return real_gates->require_permission(req, res, type, op);
            };
            deps.write_gate.resolve_session = [this](const httplib::Request& req) {
                return real_gates->resolve_session(req);
            };
        }
        deps.lookup = [calls = lookups, this](const std::string& host) {
            ++*calls;
            const std::lock_guard lock{looked_up_mutex};
            looked_up.push_back(host);
            const auto it = answers_by_name.find(host);
            return net::ResolveResult{answer_status,
                                      it == answers_by_name.end() ? answers : it->second};
        };
        deps.resolver_pool = std::make_shared<net::ResolverPool>(pool_size);
        deps.client_identities = identities;
        deps.address_rules = rules;
        routes.register_routes(sink, std::move(deps));
    }

    [[nodiscard]] auth::Session session() const {
        auth::Session s;
        s.username = "alice";
        s.role = auth::Role::admin;
        s.mcp_tier = mcp_tier;
        s.auth_source = auth_source;
        return s;
    }

    std::unique_ptr<httplib::Response> call(const std::string& method, const std::string& path,
                                            const std::string& body = {}) {
        auto res = sink.dispatch(method, path, body);
        REQUIRE(res);
        return res;
    }
    std::unique_ptr<httplib::Response> get(const std::string& suffix = {}) {
        return call("GET", kBase + suffix);
    }

    [[nodiscard]] std::vector<std::string> results(const std::string& action) const {
        std::vector<std::string> out;
        for (const auto& row : audit)
            if (row.action == action)
                out.push_back(row.result);
        return out;
    }
    [[nodiscard]] std::size_t count() {
        const auto rows = pg.store->list();
        REQUIRE(rows.has_value());
        return rows->size();
    }
    [[nodiscard]] Connection stored(std::int64_t id) {
        const auto c = pg.store->get(id);
        REQUIRE(c.has_value());
        return *c;
    }
    std::int64_t create(const json& body) {
        const auto res = call("POST", kBase, body.dump());
        INFO(res->body);
        REQUIRE(res->status == 201);
        return json::parse(res->body)["data"]["id"].get<std::int64_t>();
    }
};

json create_body(std::string slug = "records") {
    return {{"slug", std::move(slug)},
            {"host", "records.example.com"},
            {"path_prefix", "/a/b"},
            {"auth_scheme", "bearer_static"},
            {"allowed_definitions",
             json::array({{{"pack", "example_api"}, {"definition_id", "get_record"}}})},
            {"credential", {{"secret", "tok-123456"}}}};
}

/// The replace body that repeats `c`, without a credential.
json replace_body(const Connection& c) {
    json allowed = json::array();
    for (const auto& ref : c.spec.allowed)
        allowed.push_back({{"pack", ref.pack}, {"definition_id", ref.id}});
    json body{{"slug", c.spec.slug},
              {"host", c.spec.host},
              {"port", c.spec.port},
              {"path_prefix", c.spec.path_prefix},
              {"auth_scheme", std::string{name(c.spec.auth)}},
              {"allowed_definitions", allowed},
              {"revision", c.revision}};
    if (!c.spec.api_key_header.empty())
        body["api_key_header"] = c.spec.api_key_header;
    if (!c.spec.quota_group.empty())
        body["quota_group"] = c.spec.quota_group;
    return body;
}

/// A create body for an oauth2_client_credentials connection. The token endpoint is on its own
/// host, so a lookup of each name can be told apart.
json oauth_create_body(std::string slug = "tokens") {
    return {{"slug", std::move(slug)},
            {"host", "records.example.com"},
            {"auth_scheme", "oauth2_client_credentials"},
            {"oauth",
             {{"token_host", "auth.example.com"},
              {"token_path", "/oauth/token"},
              {"client_auth", "basic"},
              {"scope", "read write"},
              {"extra_fields", json::array({{{"name", "audience"}, {"value", "records"}}})}}},
            {"allowed_definitions",
             json::array({{{"pack", "example_api"}, {"definition_id", "get_record"}}})},
            {"credential", {{"user", "client-id-1"}, {"secret", "client-secret-value"}}}};
}

/// The replace body that repeats the stored oauth connection `c`, without a credential.
json oauth_replace_body(const Connection& c) {
    auto body = replace_body(c);
    json extra = json::array();
    for (const auto& field : c.spec.oauth.extra)
        extra.push_back({{"name", field.name}, {"value", field.value}});
    body["oauth"] = {{"token_host", c.spec.oauth.token_host},
                     {"token_port", c.spec.oauth.token_port},
                     {"token_path", c.spec.oauth.token_path},
                     {"client_auth", std::string{name(c.spec.oauth.client_auth)}},
                     {"scope", c.spec.oauth.scope},
                     {"extra_fields", std::move(extra)}};
    return body;
}

std::string path_of(std::int64_t id, const std::string& action = {}) {
    return std::string{kBase} + "/" + std::to_string(id) + action;
}

std::string message_of(const httplib::Response& res) {
    return json::parse(res.body)["error"]["message"].get<std::string>();
}

/// `error.reason` of an A4 error reply, or "" when the reply has none.
std::string reason_of(const httplib::Response& res) {
    const auto error = json::parse(res.body)["error"];
    return error.contains("reason") && error["reason"].is_string()
               ? error["reason"].get<std::string>()
               : std::string{};
}

/// The three credential bodies for connection `c`, carrying the numbers `c` has now.
json stage_body(const Connection& c, std::string secret, std::string user = {}) {
    json credential{{"secret", std::move(secret)}};
    if (!user.empty())
        credential["user"] = std::move(user);
    return {{"revision", c.revision},
            {"next_revision", c.next_revision},
            {"credential", std::move(credential)}};
}
json promote_body(const Connection& c) {
    return {{"revision", c.revision}, {"next_revision", c.next_revision}};
}
json discard_body(const Connection& c) {
    return {{"next_revision", c.next_revision}};
}

std::string text_of(std::span<const std::uint8_t> bytes) {
    return std::string{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

struct Mutation {
    const char* method;
    const char* suffix; // after the id; nullptr = the collection
    const char* op;
    const char* action;
    const char* label;
};

constexpr Mutation kMutations[] = {
    {"POST", nullptr, "Write", "outbound.connection.create", "POST /api/v1/outbound/connections"},
    {"PUT", "", "Write", "outbound.connection.update", "PUT /api/v1/outbound/connections/{id}"},
    {"DELETE", "", "Delete", "outbound.connection.delete",
     "DELETE /api/v1/outbound/connections/{id}"},
    {"POST", "/pause", "Write", "outbound.connection.pause",
     "POST /api/v1/outbound/connections/{id}/pause"},
    {"POST", "/resume", "Write", "outbound.connection.resume",
     "POST /api/v1/outbound/connections/{id}/resume"},
    {"POST", "/credential/stage", "Write", "outbound.connection.credential.stage",
     "POST /api/v1/outbound/connections/{id}/credential/stage"},
    {"POST", "/credential/promote", "Write", "outbound.connection.credential.promote",
     "POST /api/v1/outbound/connections/{id}/credential/promote"},
    {"POST", "/credential/discard", "Write", "outbound.connection.credential.discard",
     "POST /api/v1/outbound/connections/{id}/credential/discard"},
    {"POST", "/credential/test", "Write", "outbound.connection.credential.test",
     "POST /api/v1/outbound/connections/{id}/credential/test"},
};

/// The path and body of mutation `m` against the existing connection `id`.
std::pair<std::string, std::string> request_for(Harness& h, const Mutation& m, std::int64_t id) {
    if (m.suffix == nullptr)
        return {kBase, create_body("second").dump()};
    std::string body;
    const std::string_view suffix{m.suffix};
    if (std::string_view{m.method} == "PUT")
        body = replace_body(h.stored(id)).dump();
    else if (suffix == "/credential/stage")
        body = stage_body(h.stored(id), "next-tok-123456").dump();
    else if (suffix == "/credential/promote" || suffix == "/credential/test")
        body = promote_body(h.stored(id)).dump();
    else if (suffix == "/credential/discard")
        body = discard_body(h.stored(id)).dump();
    return {path_of(id, m.suffix), body};
}

/// Nothing about the one stored connection moved and no second one appeared.
void check_unchanged(Harness& h, std::int64_t id) {
    REQUIRE(h.count() == 1);
    const auto c = h.stored(id);
    CHECK(c.revision == 1);
    CHECK_FALSE(c.paused);
    // A stage moves next_revision and stores a next credential, not the revision.
    CHECK(c.next_revision == 0);
    CHECK_FALSE(c.next_staged_at.has_value());
}

yuzu::test::PgTestTemplate real_gates_rbac_tpl{
    "rbacstore_outboundadmin", [](const std::string& dsn) {
        pg::PgPool pool{{.conninfo = dsn, .size = 1}};
        RbacStore store{pool};
        if (!store.is_open())
            throw std::runtime_error("rbac (outbound admin) template: store failed to migrate");
    }};

/// The real `AuthRoutes` gates over a real RBAC store (enforced) and API token store, with one
/// durable Administrator, "minter".
struct RealGates {
    Config cfg{};
    yuzu::MetricsRegistry metrics;
    auth::AuthManager auth_mgr{};
    pg::PgPool pool;
    RbacStore rbac;
    yuzu::test::ApiTokenStorePg api_tokens;
    std::shared_mutex oidc_mu;
    std::unique_ptr<oidc::OidcProvider> oidc_provider;
    std::unique_ptr<AuthRoutes> ar;

    explicit RealGates(const std::string& dsn) : pool{{.conninfo = dsn, .size = 2}}, rbac{pool} {
        REQUIRE(pool.valid());
        REQUIRE(rbac.is_open());
        rbac.set_rbac_enabled(true);
        auth_mgr.set_metrics_registry(&metrics);
        REQUIRE(auth_mgr.upsert_user("minter", "correct-horse-battery-staple", auth::Role::admin));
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
        const auto raw = api_tokens->create_token("outbound-admin-test", "minter", now + 3600,
                                                  scope_service, "");
        REQUIRE(raw.has_value());
        return "Bearer " + *raw;
    }
};

class LogCapture {
public:
    LogCapture() : saved_(spdlog::default_logger()) {
        sink_ = std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_);
        auto logger = std::make_shared<spdlog::logger>("outbound_admin_capture", sink_);
        logger->set_level(spdlog::level::trace);
        logger->set_pattern("%v");
        spdlog::set_default_logger(logger);
    }
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    [[nodiscard]] std::string text() const { return stream_.str(); }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::sinks::ostream_sink_mt> sink_;
    std::shared_ptr<spdlog::logger> saved_;
};

std::string base64_of(std::string_view s) {
    std::string out;
    outbound::detail::append_base64(out, s);
    return out;
}

std::string hex_of(std::string_view s) {
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string out;
    for (const char c : s) {
        out += kDigits[static_cast<unsigned char>(c) >> 4];
        out += kDigits[static_cast<unsigned char>(c) & 0xF];
    }
    return out;
}

std::string url_encoded_of(std::string_view s) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    for (const char c : s) {
        const auto b = static_cast<unsigned char>(c);
        if (std::isalnum(b) || c == '-' || c == '.' || c == '_' || c == '~') {
            out += c;
        } else {
            out += '%';
            out += kDigits[b >> 4];
            out += kDigits[b & 0xF];
        }
    }
    return out;
}

} // namespace

TEST_CASE("outbound connection routes[pg]: create, read, replace, pause, resume and delete",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();

    const auto made = h.call("POST", kBase, create_body().dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    CHECK(made->get_header_value("Cache-Control") == "no-store, private");
    CHECK(made->get_header_value("Vary") == "Authorization, Cookie, X-Yuzu-Token");
    CHECK_FALSE(made->get_header_value("X-Correlation-Id").empty());
    const auto body = json::parse(made->body);
    CHECK(body.at("meta").at("api_version") == "v1");
    const auto id = body.at("data").at("id").get<std::int64_t>();
    CHECK(made->get_header_value("Location") == path_of(id));
    CHECK(body.at("data").at("slug") == "records");
    CHECK(body.at("data").at("port") == 443);
    CHECK(body.at("data").at("has_credential") == true);
    CHECK(body.at("data").at("revision") == 1);
    CHECK(body.at("data").at("paused") == false);
    CHECK(body.at("data").at("allowed_definitions").at(0).at("available") == true);
    CHECK_FALSE(body.at("data").contains("audit_persisted"));
    CHECK(h.results("outbound.connection.create") ==
          std::vector<std::string>{"attempted", "success"});
    REQUIRE(h.audit.size() >= 2);
    CHECK(h.audit[0].target_type == "OutboundConnection");
    CHECK(h.audit[0].target_id == "new");
    CHECK(h.audit[1].target_id == std::to_string(id));
    CHECK(h.audit[1].detail.find("credential=set") != std::string::npos);

    const auto rows_before_reads = h.audit.size();
    const auto one = h.get("/" + std::to_string(id));
    CHECK(one->status == 200);
    CHECK(json::parse(one->body)["data"] == body.at("data"));
    CHECK(one->get_header_value("Cache-Control") == "no-store, private");
    const auto all = h.get();
    CHECK(all->status == 200);
    const auto listed = json::parse(all->body)["data"];
    CHECK(listed.at("total") == 1);
    CHECK(listed.at("connections").at(0) == body.at("data"));
    CHECK(h.audit.size() == rows_before_reads); // reads write no row

    auto replace = replace_body(h.stored(id));
    replace["allowed_definitions"] =
        json::array({{{"pack", "other_api"}, {"definition_id", "ping"}}});
    const auto put = h.call("PUT", path_of(id), replace.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK(json::parse(put->body)["data"]["revision"] == 2);
    CHECK(h.stored(id).spec.allowed == std::vector<DefinitionRef>{{"other_api", "ping"}});
    CHECK(h.results("outbound.connection.update") ==
          std::vector<std::string>{"attempted", "success"});
    CHECK(h.audit.back().detail.find("credential=kept") != std::string::npos);
    CHECK(h.audit.back().detail.find("added=other_api:ping") != std::string::npos);
    CHECK(h.audit.back().detail.find("removed=example_api:get_record") != std::string::npos);

    const auto paused = h.call("POST", path_of(id, "/pause"));
    REQUIRE(paused->status == 200);
    CHECK(json::parse(paused->body)["data"]["paused"] == true);
    CHECK(h.call("POST", path_of(id, "/pause"))->status == 200); // idempotent, audited again
    CHECK(h.results("outbound.connection.pause").size() == 4);
    const auto resumed = h.call("POST", path_of(id, "/resume"));
    REQUIRE(resumed->status == 200);
    CHECK(json::parse(resumed->body)["data"]["paused"] == false);

    const auto gone = h.call("DELETE", path_of(id));
    REQUIRE(gone->status == 200);
    CHECK(json::parse(gone->body)["data"] == json{{"id", id}, {"removed", true}});
    CHECK(h.count() == 0);
    CHECK(h.results("outbound.connection.delete") ==
          std::vector<std::string>{"attempted", "success"});
    CHECK(h.audit.back().detail.find("slug=records") != std::string::npos);
    CHECK(h.get("/" + std::to_string(id))->status == 404);
}

TEST_CASE("outbound connection routes[pg]: permission, step-up and operation per route",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    for (const auto& m : kMutations) {
        INFO(m.label);
        const auto [path, body] = request_for(h, m, id);
        h.perm_calls.clear();
        h.step_up_labels.clear();
        h.audit.clear();

        h.denied_op = m.op;
        CHECK(h.call(m.method, path, body)->status == 403);
        CHECK(h.perm_calls == std::vector<std::string>{std::string{"OutboundConnection:"} + m.op});
        CHECK(h.step_up_labels.empty());
        h.denied_op.reset();

        h.step_up_ok = false;
        CHECK(h.call(m.method, path, body)->status == 401);
        CHECK(h.step_up_labels == std::vector<std::string>{m.label});
        h.step_up_ok = true;

        CHECK(h.results(m.action).empty());
        check_unchanged(h, id);
    }
    h.perm_calls.clear();
    h.denied_op = "Read";
    CHECK(h.get()->status == 403);
    CHECK(h.get("/" + std::to_string(id))->status == 403);
    CHECK(h.perm_calls ==
          std::vector<std::string>{"OutboundConnection:Read", "OutboundConnection:Read"});
    h.denied_op.reset();
    h.authenticated = false;
    CHECK(h.get()->status == 401);
}

TEST_CASE("outbound connection routes[pg]: the real gates refuse a service-scoped token on every "
          "route",
          "[pg][outbound_connection_routes][service_scope]") {
    YUZU_REQUIRE_PG_DB_TPL(rbac_db, real_gates_rbac_tpl);
    RealGates gates{rbac_db.dsn()};
    // The service-scoped ceiling holds the grants, so what refuses is the default deny of a
    // service-scoped token, not a missing permission.
    for (const char* op : {"Read", "Write", "Delete"})
        REQUIRE(gates.rbac.set_permission({"ITServiceOwner", "OutboundConnection", op, "allow"})
                    .has_value());

    Harness h;
    h.real_gates = gates.ar.get();
    h.start();
    const std::string plain = gates.bearer("");
    const std::string scoped = gates.bearer("printers");

    // Control: the same minter's unscoped token is admitted by the same gates.
    h.sink.default_headers = {{"Authorization", plain}};
    const auto id = h.create(create_body());
    CHECK(h.get()->status == 200);

    h.sink.default_headers = {{"Authorization", scoped}};
    const auto refused = [](const httplib::Response& res) {
        INFO(res.body);
        CHECK(res.status == 403);
        CHECK(res.body.find("global-safe allow-list") != std::string::npos);
    };
    refused(*h.get());
    refused(*h.get("/" + std::to_string(id)));
    // The health route is gated before its closure is read: this harness wires no closure, so a
    // route that skipped the gates would answer 503 here, not 403.
    refused(*h.get("/health"));
    for (const auto& m : kMutations) {
        INFO(m.label);
        const auto [path, body] = request_for(h, m, id);
        refused(*h.call(m.method, path, body));
    }
    check_unchanged(h, id);
}

TEST_CASE("outbound connection routes[pg]: a cross-site cookie write changes nothing",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    h.auth_source = "local";
    for (const auto& m : kMutations) {
        INFO(m.label);
        const auto [path, body] = request_for(h, m, id);
        const auto res =
            h.sink.dispatch(m.method, path, body, "application/json",
                            {{"Host", "yuzu.example.com"}, {"Origin", "https://evil.example.com"}});
        REQUIRE(res);
        CHECK(res->status == 403);
        check_unchanged(h, id);
    }
}

TEST_CASE("outbound connection routes[pg]: an MCP-tier token never writes over REST",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    for (const std::string tier : {"readonly", "operator", "supervised"}) {
        h.mcp_tier = tier;
        h.auth_source = "mcp_token";
        for (const auto& m : kMutations) {
            INFO(tier << " " << m.label);
            const auto [path, body] = request_for(h, m, id);
            h.audit.clear();
            CHECK(h.call(m.method, path, body)->status == 403);
            CHECK(h.results(m.action) == std::vector<std::string>{"denied"});
            check_unchanged(h, id);
        }
        CHECK(h.get()->status == 200);
    }
}

TEST_CASE("outbound connection routes[pg]: unwired gates, a missing or closed store give 503",
          "[pg][outbound_connection_routes]") {
    SECTION("no auth or permission gate") {
        Harness h;
        h.wire_auth = false;
        h.start();
        CHECK(h.get()->status == 503);
        CHECK(h.call("POST", kBase, create_body().dump())->status == 503);
        CHECK(h.count() == 0);
    }
    SECTION("no store") {
        Harness h;
        h.wire_store = false;
        h.start();
        CHECK(h.get()->status == 503);
        CHECK(h.get("/1")->status == 503);
        for (const auto& m : kMutations) {
            INFO(m.label);
            const std::string path =
                m.suffix == nullptr ? std::string{kBase} : path_of(1, m.suffix);
            CHECK(h.call(m.method, path, create_body().dump())->status == 503);
        }
        CHECK(h.lookups->load() == 0);
    }
    SECTION("a store that did not open") {
        Harness h;
        // An unparseable DSN gives an invalid pool, so this store never opens.
        pg::PgPool bad{{.conninfo = "this is not a conninfo string"}};
        h.pg.store = std::make_unique<OutboundConnectionStore>(bad, *h.pg.codec,
                                                               yuzu::test::admin_catalogue());
        h.start();
        CHECK(h.get()->status == 503);
        CHECK(h.call("DELETE", path_of(1))->status == 503);
        // The three credential routes answer 503 as well, and write no row.
        h.audit.clear();
        CHECK(h.call("POST", path_of(1, "/credential/stage"),
                     R"({"revision":1,"next_revision":0,"credential":{"secret":"s3cret-token"}})")
                  ->status == 503);
        CHECK(
            h.call("POST", path_of(1, "/credential/promote"), R"({"revision":1,"next_revision":0})")
                ->status == 503);
        CHECK(h.call("POST", path_of(1, "/credential/discard"), R"({"next_revision":0})")->status ==
              503);
        CHECK(h.audit.empty());
        h.pg.store.reset();
    }
}

TEST_CASE("outbound connection routes[pg]: no attempted row, no change",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    h.audit_fails = {"attempted"};
    for (const auto& m : kMutations) {
        INFO(m.label);
        // The test reaches its attempted row only for an oauth connection with a staged value: it
        // has its own case.
        if (m.suffix != nullptr && std::string_view{m.suffix} == "/credential/test")
            continue;
        const auto [path, body] = request_for(h, m, id);
        const auto res = h.call(m.method, path, body);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        check_unchanged(h, id);
    }
}

TEST_CASE("outbound connection routes[pg]: a lost success row keeps the 2xx and says so",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    h.audit_fails = {"success"};
    const auto lost = [](const httplib::Response& res, int status) {
        INFO(res.body);
        CHECK(res.status == status);
        CHECK(res.get_header_value("Sec-Audit-Failed") == "true");
        CHECK(json::parse(res.body)["data"]["audit_persisted"] == false);
    };
    const auto made = h.call("POST", kBase, create_body().dump());
    lost(*made, 201);
    const auto id = json::parse(made->body)["data"]["id"].get<std::int64_t>();
    lost(*h.call("PUT", path_of(id), replace_body(h.stored(id)).dump()), 200);
    lost(*h.call("POST", path_of(id, "/pause")), 200);
    lost(*h.call("POST", path_of(id, "/resume")), 200);
    const auto credential_path = [&](const char* suffix) {
        return path_of(id, std::string{"/credential/"} + suffix);
    };
    lost(*h.call("POST", credential_path("stage"), stage_body(h.stored(id), "next-tok-1").dump()),
         200);
    lost(*h.call("POST", credential_path("promote"), promote_body(h.stored(id)).dump()), 200);
    lost(*h.call("POST", credential_path("stage"), stage_body(h.stored(id), "next-tok-2").dump()),
         200);
    lost(*h.call("POST", credential_path("discard"), discard_body(h.stored(id)).dump()), 200);
    lost(*h.call("DELETE", path_of(id)), 200);
    CHECK(h.count() == 0);
}

TEST_CASE("outbound connection routes[pg]: unknown ids, taken slug and stale revision",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    for (const std::string bad : {"999999", "99999999999999999999999999"}) {
        INFO(bad);
        CHECK(h.get("/" + bad)->status == 404);
        h.audit.clear();
        CHECK(h.call("DELETE", std::string{kBase} + "/" + bad)->status == 404);
        CHECK(h.call("POST", std::string{kBase} + "/" + bad + "/pause")->status == 404);
        CHECK(h.call("PUT", std::string{kBase} + "/" + bad, replace_body(h.stored(id)).dump())
                  ->status == 404);
        REQUIRE(h.audit.size() == 3);
        for (const auto& row : h.audit)
            CHECK(row.result == "denied");
    }

    h.audit.clear();
    const auto taken = h.call("POST", kBase, create_body().dump());
    CHECK(taken->status == 409);
    CHECK(h.results("outbound.connection.create") ==
          std::vector<std::string>{"attempted", "denied"});

    auto stale = replace_body(h.stored(id));
    stale["revision"] = 7;
    const auto changed = h.call("PUT", path_of(id), stale.dump());
    CHECK(changed->status == 409);
    CHECK(json::parse(changed->body)["error"].value("retry_after_ms", json{}).is_null());
    CHECK(reason_of(*changed) == "changed");
    CHECK(h.stored(id).revision == 1);

    auto renamed = replace_body(h.stored(id));
    renamed["slug"] = "renamed";
    CHECK(h.call("PUT", path_of(id), renamed.dump())->status == 400);
    CHECK(h.stored(id).spec.slug == "records");
}

TEST_CASE(
    "outbound connection routes[pg]: every audit row names the stored id, not the path's digits",
    "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string padded = "/00" + std::to_string(id) + "/";
    const std::string target = std::to_string(id);
    const auto only_target = [&](const std::string& action) {
        std::size_t n = 0;
        for (const auto& row : h.audit) {
            if (row.action != action)
                continue;
            ++n;
            INFO(action << " " << row.result);
            CHECK(row.target_id == target);
        }
        CHECK(n >= 2); // an attempted row and an outcome row
    };
    const std::string base = std::string{kBase} + padded.substr(0, padded.size() - 1);

    h.audit.clear();
    CHECK(h.call("POST", base + "/pause")->status == 200);
    only_target("outbound.connection.pause");
    h.audit.clear();
    CHECK(h.call("POST", base + "/resume")->status == 200);
    only_target("outbound.connection.resume");
    h.audit.clear();
    CHECK(h.call("PUT", base, replace_body(h.stored(id)).dump())->status == 200);
    only_target("outbound.connection.update");
    // A refusal before the connection is read (a bad body) names the same target.
    h.audit.clear();
    CHECK(h.call("PUT", base, "{}")->status == 400);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].target_id == target);
    h.audit.clear();
    CHECK(h.call("DELETE", base)->status == 200);
    only_target("outbound.connection.delete");

    // Digits that are no id never become an audit value; an MCP-tier refusal uses the same rule.
    h.audit.clear();
    const std::string huge(60, '9');
    CHECK(h.call("POST", std::string{kBase} + "/" + huge + "/pause")->status == 404);
    h.mcp_tier = "supervised";
    h.auth_source = "mcp_token";
    CHECK(h.call("DELETE", std::string{kBase} + "/" + huge)->status == 403);
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit) {
        INFO(row.line());
        CHECK(row.target_id == "invalid-id");
    }
}

TEST_CASE("outbound connection routes[pg]: the quota group is written, read and audited",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();

    auto with_group = create_body("grouped");
    with_group["quota_group"] = "vendor_a";
    const auto made = h.call("POST", kBase, with_group.dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    const auto id = json::parse(made->body)["data"]["id"].get<std::int64_t>();
    CHECK(json::parse(made->body)["data"]["quota_group"] == "vendor_a");
    CHECK(h.stored(id).spec.quota_group == "vendor_a");
    CHECK(h.audit.back().detail.find(" quota_group=vendor_a") != std::string::npos);
    CHECK(json::parse(h.get("/" + std::to_string(id))->body)["data"]["quota_group"] == "vendor_a");
    CHECK(json::parse(h.get()->body)["data"]["connections"][0]["quota_group"] == "vendor_a");

    // A connection created without the key is alone, and the view says so.
    const auto alone = h.create(create_body("alone"));
    CHECK(h.stored(alone).spec.quota_group.empty());
    CHECK(json::parse(h.get("/" + std::to_string(alone))->body)["data"]["quota_group"] == "");

    // Only the group changes: no credential is asked for or sealed again, the revision moves.
    auto change = replace_body(h.stored(id));
    change["quota_group"] = "vendor_b";
    const auto put = h.call("PUT", path_of(id), change.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK(json::parse(put->body)["data"]["quota_group"] == "vendor_b");
    CHECK(json::parse(put->body)["data"]["revision"] == 2);
    CHECK(h.audit.back().detail.find("credential=kept") != std::string::npos);
    CHECK(h.audit.back().detail.find(" quota_group=vendor_b") != std::string::npos);

    // A replace without the key clears it.
    auto cleared = replace_body(h.stored(id));
    cleared.erase("quota_group");
    REQUIRE(h.call("PUT", path_of(id), cleared.dump())->status == 200);
    CHECK(h.stored(id).spec.quota_group.empty());

    // A refused group is a 400 that names the field, writes one denied row and changes nothing.
    for (const char* bad : {"Vendor", "1a", "a b", "a:b", "c:1"}) {
        INFO(bad);
        h.audit.clear();
        auto body = replace_body(h.stored(id));
        body["quota_group"] = bad;
        const auto refused = h.call("PUT", path_of(id), body.dump());
        CHECK(refused->status == 400);
        CHECK(message_of(*refused).find("quota_group") != std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail.find("reason=bad_quota_group") != std::string::npos);
        CHECK(h.stored(id).spec.quota_group.empty());
    }
    h.audit.clear();
    auto too_long = replace_body(h.stored(id));
    too_long["quota_group"] = std::string(65, 'a');
    CHECK(h.call("PUT", path_of(id), too_long.dump())->status == 400);
    auto not_text = replace_body(h.stored(id));
    not_text["quota_group"] = 7;
    CHECK(h.call("PUT", path_of(id), not_text.dump())->status == 400);
    auto bad_create = create_body("refused");
    bad_create["quota_group"] = "Not Allowed";
    CHECK(h.call("POST", kBase, bad_create.dump())->status == 400);
    CHECK(h.count() == 2);
    CHECK(h.stored(id).spec.quota_group.empty());
}

TEST_CASE("outbound connection routes[pg]: replace keeps the credential or demands it",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    auto moved = replace_body(h.stored(id));
    moved["port"] = 8443;
    const auto refused = h.call("PUT", path_of(id), moved.dump());
    CHECK(refused->status == 400);
    CHECK(message_of(*refused) == "credential is required");
    CHECK(h.stored(id).spec.port == 443);
    moved["credential"] = {{"secret", "tok-new"}};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 200);
    CHECK(h.stored(id).spec.port == 8443);
    CHECK(h.audit.back().detail.find("credential=set") != std::string::npos);

    auto open = replace_body(h.stored(id));
    open["auth_scheme"] = "none";
    open["credential"] = {{"secret", "tok"}};
    CHECK(h.call("PUT", path_of(id), open.dump())->status == 400);
    open.erase("credential");
    CHECK(h.call("PUT", path_of(id), open.dump())->status == 200);
    CHECK(h.audit.back().detail.find("credential=none") != std::string::npos);
}

TEST_CASE("outbound connection routes[pg]: the host is judged on create and on a host change",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();

    h.answers = {"10.0.0.5"};
    const auto private_host = h.call("POST", kBase, create_body().dump());
    CHECK(private_host->status == 400);
    CHECK(private_host->body.find("10.0.0.5") == std::string::npos);
    CHECK(private_host->body.find("private") == std::string::npos);
    CHECK(h.count() == 0);
    CHECK(h.results("outbound.connection.create") == std::vector<std::string>{"denied"});

    h.answer_status = net::ResolveStatus::kNotFound;
    h.answers = {};
    const auto unresolved = h.call("POST", kBase, create_body().dump());
    CHECK(unresolved->status == 400);
    CHECK(message_of(*unresolved) == "the host did not resolve to a public address");
    CHECK(h.count() == 0);

    auto literal = create_body("literal");
    literal["host"] = "10.0.0.9";
    CHECK(h.call("POST", kBase, literal.dump())->status == 400);
    CHECK(h.count() == 0);

    h.answer_status = net::ResolveStatus::kOk;
    h.answers = {"93.184.216.34"};
    const auto id = h.create(create_body());

    // Unchanged host: no lookup, so an outage does not block a replace, pause, resume or delete.
    h.answer_status = net::ResolveStatus::kNotFound;
    h.answers = {};
    const int before = h.lookups->load();
    auto same = replace_body(h.stored(id));
    same["allowed_definitions"] = json::array();
    CHECK(h.call("PUT", path_of(id), same.dump())->status == 200);
    CHECK(h.call("POST", path_of(id, "/pause"))->status == 200);
    CHECK(h.call("POST", path_of(id, "/resume"))->status == 200);
    CHECK(h.lookups->load() == before);

    auto moved = replace_body(h.stored(id));
    moved["host"] = "other.example.com";
    moved["credential"] = {{"secret", "tok-new"}};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 400);
    CHECK(h.lookups->load() == before + 1);
    CHECK(h.stored(id).spec.host == "records.example.com");
    CHECK(h.call("DELETE", path_of(id))->status == 200);
    CHECK(h.lookups->load() == before + 1);
}

TEST_CASE("outbound connection routes[pg]: a full lookup pool is a retryable 503",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.pool_size = 0;
    h.start();
    const auto res = h.call("POST", kBase, create_body().dump());
    CHECK(res->status == 503);
    CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.results("outbound.connection.create") == std::vector<std::string>{"failure"});
    CHECK(h.count() == 0);
}

TEST_CASE("outbound connection routes[pg]: this server's own address is refused on create and on "
          "a host change",
          "[pg][outbound_connection_routes][outbound_address_rules]") {
    OwnSet own;
    Harness h;
    h.rules = own.rules();
    h.start();

    // The name resolves to an address this server holds: refused, nothing stored, no address shown.
    own.addresses = {"93.184.216.34"};
    const auto mine = h.call("POST", kBase, create_body().dump());
    CHECK(mine->status == 400);
    CHECK(message_of(*mine) == "destination refused: the host must be a public address that is "
                               "not one of this server's own");
    CHECK(mine->body.find("93.184.216.34") == std::string::npos);
    CHECK(h.count() == 0);
    CHECK(h.results("outbound.connection.create") == std::vector<std::string>{"denied"});
    CHECK(own.reads == 1);

    // A literal is judged by the same rules.
    own.addresses = {"93.184.216.40"};
    auto literal = create_body("literal");
    literal["host"] = "93.184.216.40";
    CHECK(h.call("POST", kBase, literal.dump())->status == 400);
    CHECK(h.count() == 0);

    // Another address: stored. A replace that keeps the host reads nothing.
    own.addresses = {"93.184.216.99"};
    const auto id = h.create(create_body());
    const int reads_after_create = own.reads;
    auto same = replace_body(h.stored(id));
    same["allowed_definitions"] = json::array();
    CHECK(h.call("PUT", path_of(id), same.dump())->status == 200);
    CHECK(own.reads == reads_after_create);

    // A replace with a new host that resolves to an own address is refused and changes nothing.
    h.answers_by_name["other.example.com"] = {"93.184.216.99"};
    auto moved = replace_body(h.stored(id));
    moved["host"] = "other.example.com";
    moved["credential"] = {{"secret", "tok-new"}};
    const auto refused = h.call("PUT", path_of(id), moved.dump());
    CHECK(refused->status == 400);
    CHECK(h.stored(id).spec.host == "records.example.com");
    CHECK(own.reads == reads_after_create + 1);

    // A private address is refused by its class, before the own set is read.
    h.answers_by_name["other.example.com"] = {"10.0.0.5"};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 400);
    CHECK(own.reads == reads_after_create + 1);
}

TEST_CASE("outbound connection routes[pg]: an unreadable own-address set is a retryable 503 on "
          "create and on a host change",
          "[pg][outbound_connection_routes][outbound_address_rules]") {
    OwnSet own;
    Harness h;
    h.rules = own.rules();
    h.start();
    const auto id = h.create(create_body());
    own.unknown = true;

    const auto refused = h.call("POST", kBase, create_body("second").dump());
    INFO(refused->body);
    CHECK(refused->status == 503);
    CHECK(reason_of(*refused) == "own_addresses_unavailable");
    CHECK(message_of(*refused) == "this server's own addresses could not be determined");
    CHECK(json::parse(refused->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.count() == 1);
    CHECK(h.results("outbound.connection.create").back() == "failure");
    CHECK(h.audit.back().detail.find("reason=own_addresses_unavailable") != std::string::npos);

    auto moved = replace_body(h.stored(id));
    moved["host"] = "other.example.com";
    moved["credential"] = {{"secret", "tok-new"}};
    const auto replace = h.call("PUT", path_of(id), moved.dump());
    CHECK(replace->status == 503);
    CHECK(reason_of(*replace) == "own_addresses_unavailable");
    CHECK(h.stored(id).spec.host == "records.example.com");

    // A replace that keeps the host reads nothing, so it still succeeds.
    auto kept = replace_body(h.stored(id));
    kept["allowed_definitions"] = json::array();
    const int reads_before = own.reads;
    CHECK(h.call("PUT", path_of(id), kept.dump())->status == 200);
    CHECK(own.reads == reads_before);
}

TEST_CASE("outbound connection routes[pg]: a write answered own_addresses_unavailable logs one "
          "warning with no address and no secret",
          "[pg][outbound_connection_routes][outbound_address_rules]") {
    // The warning is throttled per process by slug: this slug is used by this case only.
    const std::string slug = "own_write_warning";
    OwnSet own;
    own.addresses = {"93.184.216.34"};
    own.unknown = true;
    Harness h;
    h.rules = own.rules();
    h.start();
    LogCapture logs;
    const auto first = h.call("POST", kBase, create_body(slug).dump());
    const auto second = h.call("POST", kBase, create_body(slug).dump());
    const std::string text = logs.text();
    CHECK(first->status == 503);
    CHECK(second->status == 503);
    const auto count = [&text](std::string_view needle) {
        std::size_t n = 0;
        for (auto at = text.find(needle); at != std::string::npos;
             at = text.find(needle, at + needle.size()))
            ++n;
        return n;
    };
    CHECK(count("this server's network interfaces could not be read") == 1);
    CHECK(count(slug) == 1);
    CHECK(text.find("93.184.216.34") == std::string::npos);
    CHECK(text.find("tok-123456") == std::string::npos);
}

TEST_CASE("outbound connection routes[pg]: rules with no own-address reader refuse a create",
          "[pg][outbound_connection_routes][outbound_address_rules]") {
    Harness h;
    h.rules = std::make_shared<const AddressRules>();
    h.start();
    const auto none = h.call("POST", kBase, create_body().dump());
    CHECK(none->status == 503);
    CHECK(reason_of(*none) == "own_addresses_unavailable");
    CHECK(h.count() == 0);
}

TEST_CASE("outbound connection routes[pg]: no rules leave the host check to the address class",
          "[pg][outbound_connection_routes][outbound_address_rules]") {
    Harness h;
    h.start();
    CHECK(h.call("POST", kBase, create_body().dump())->status == 201);
}

TEST_CASE("outbound connection routes[pg]: the token host is judged against this server's own "
          "addresses too",
          "[pg][outbound_connection_routes][outbound_oauth][outbound_address_rules]") {
    OwnSet own;
    Harness h;
    h.rules = own.rules();
    h.start();

    // The connection host passes; the token host resolves to an own address.
    h.answers_by_name["auth.example.com"] = {"93.184.216.35"};
    own.addresses = {"93.184.216.35"};
    const auto mine = h.call("POST", kBase, oauth_create_body().dump());
    CHECK(mine->status == 400);
    CHECK(message_of(*mine) == "destination refused: the token host must be a public address that "
                               "is not one of this server's own");
    CHECK(mine->body.find("93.184.216.35") == std::string::npos);
    CHECK(h.count() == 0);
    CHECK(own.reads == 2); // one read for each judgement
    CHECK(h.audit.back().detail.find("reason=token_destination_refused") != std::string::npos);

    // The set is readable for the connection host and not for the token host.
    own.reads = 0;
    own.fail_on_read = 2;
    const auto blind = h.call("POST", kBase, oauth_create_body().dump());
    CHECK(blind->status == 503);
    CHECK(reason_of(*blind) == "own_addresses_unavailable");
    CHECK(h.count() == 0);

    // Not an own address: stored.
    own.fail_on_read = 0;
    own.addresses = {"93.184.216.77"};
    CHECK(h.call("POST", kBase, oauth_create_body().dump())->status == 201);
}

TEST_CASE("outbound connection routes[pg]: a replace that moves only the token host judges it "
          "against this server's own addresses",
          "[pg][outbound_connection_routes][outbound_oauth][outbound_address_rules]") {
    OwnSet own;
    Harness h;
    h.rules = own.rules();
    h.start();
    own.addresses = {"93.184.216.77"};
    const auto id = h.create(oauth_create_body());
    own.reads = 0;

    auto moved = oauth_replace_body(h.stored(id));
    moved["oauth"]["token_host"] = "auth2.example.com";
    moved["credential"] = {{"user", "client-id-1"}, {"secret", "client-secret-value"}};

    // The new token host is the server's own: refused, nothing changes, one read.
    h.answers_by_name["auth2.example.com"] = {"93.184.216.77"};
    const auto mine = h.call("PUT", path_of(id), moved.dump());
    CHECK(mine->status == 400);
    CHECK(message_of(*mine) == "destination refused: the token host must be a public address that "
                               "is not one of this server's own");
    CHECK(mine->body.find("93.184.216.77") == std::string::npos);
    CHECK(h.stored(id).spec.oauth.token_host == "auth.example.com");
    CHECK(h.stored(id).revision == 1);
    CHECK(own.reads == 1);
    CHECK(h.audit.back().detail.find("reason=token_destination_refused") != std::string::npos);

    // The set cannot be determined: 503, retryable, nothing changes.
    own.unknown = true;
    const auto blind = h.call("PUT", path_of(id), moved.dump());
    INFO(blind->body);
    CHECK(blind->status == 503);
    CHECK(reason_of(*blind) == "own_addresses_unavailable");
    CHECK(json::parse(blind->body)["error"]["retry_after_ms"] == 5000);
    CHECK(h.stored(id).spec.oauth.token_host == "auth.example.com");
    CHECK(h.stored(id).revision == 1);
    CHECK(h.audit.back().detail.find("reason=own_addresses_unavailable") != std::string::npos);

    // Another address, and the set readable again: stored.
    own.unknown = false;
    own.addresses = {"93.184.216.78"};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 200);
    CHECK(h.stored(id).spec.oauth.token_host == "auth2.example.com");
}

TEST_CASE("outbound connection routes[pg]: a refused body writes one denied row",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const auto refused = [&](const std::string& method, const std::string& path,
                             const std::string& body, const std::string& action,
                             const std::string& target) {
        h.audit.clear();
        const auto res = h.call(method, path, body);
        INFO(body << " -> " << res->body);
        CHECK(res->status == 400);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].action == action);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].target_id == target);
    };
    const std::string create_action = "outbound.connection.create";
    refused("POST", kBase, "not json", create_action, "new");
    auto unknown = create_body("x");
    unknown["paused"] = true;
    refused("POST", kBase, unknown.dump(), create_action, "new");
    auto bad_slug = create_body("Bad Slug");
    refused("POST", kBase, bad_slug.dump(), create_action, "new");
    auto no_cred = create_body("x");
    no_cred.erase("credential");
    refused("POST", kBase, no_cred.dump(), create_action, "new");
    auto unknown_def = create_body("x");
    unknown_def["allowed_definitions"] =
        json::array({{{"pack", "example_api"}, {"definition_id", "nope"}}});
    refused("POST", kBase, unknown_def.dump(), create_action, "new");
    refused("PUT", path_of(id), "{}", "outbound.connection.update", std::to_string(id));
    check_unchanged(h, id);

    h.audit.clear();
    const std::string huge(kConnectionBodyMaxBytes + 1, 'a');
    const auto too_big = h.call("POST", kBase, huge);
    CHECK(too_big->status == 413);
    CHECK(reason_of(*too_big) == "body_too_large");
}

TEST_CASE("outbound connection routes[pg]: T-LEAK no credential in a reply, audit row or log",
          "[pg][outbound_connection_routes][security]") {
    LogCapture logs;
    Harness h;
    h.start();
    const std::string user = "leak user+name";
    const std::string basic_secret = "Basic S3cret/with space&=?%";
    const std::string bearer_secret = "Bearer+S3cret/value==&?";
    const std::string key_secret = "Key+S3cret/value==&?";

    std::string replies;
    const auto send = [&](const std::string& method, const std::string& path,
                          const std::string& body = {}) {
        auto res = h.call(method, path, body);
        replies += res->body + "\n";
        for (const auto& [name, value] : res->headers)
            replies += name + ": " + value + "\n";
        return res;
    };
    const auto make = [&](const std::string& slug, const std::string& scheme,
                          const json& credential) {
        auto body = create_body(slug);
        body["auth_scheme"] = scheme;
        body["credential"] = credential;
        if (scheme == "api_key_header")
            body["api_key_header"] = "X-Service-Key";
        const auto res = send("POST", kBase, body.dump());
        REQUIRE(res->status == 201);
        const auto id = json::parse(res->body)["data"]["id"].get<std::int64_t>();
        // Errors after a credential was read: taken slug, a moved destination, a refused host.
        CHECK(send("POST", kBase, body.dump())->status == 409);
        auto replace = replace_body(h.stored(id));
        replace["credential"] = credential;
        replace["revision"] = 99;
        CHECK(send("PUT", path_of(id), replace.dump())->status == 409);
        replace["revision"] = h.stored(id).revision;
        CHECK(send("PUT", path_of(id), replace.dump())->status == 200);
        replace["unknown"] = credential;
        CHECK(send("PUT", path_of(id), replace.dump())->status == 400);
        send("GET", path_of(id));
        send("POST", path_of(id, "/pause"));
    };
    make("leak_basic", "basic", {{"user", user}, {"secret", basic_secret}});
    make("leak_bearer", "bearer_static", {{"secret", bearer_secret}});
    make("leak_key", "api_key_header", {{"secret", key_secret}});
    send("GET", kBase);

    std::string audit;
    for (const auto& row : h.audit)
        audit += row.line() + "\n";
    REQUIRE(replies.find("leak_basic") != std::string::npos); // the scan reads replies
    REQUIRE(audit.find("leak_basic") != std::string::npos);
    REQUIRE(logs.text().find("outbound_connection_store") != std::string::npos);

    std::vector<std::string> needles{user, basic_secret, bearer_secret, key_secret};
    for (std::size_t i = 0; i < 4; ++i) {
        const std::string raw = needles[i];
        needles.push_back(base64_of(raw));
        needles.push_back(url_encoded_of(raw));
        needles.push_back(hex_of(raw));
    }
    needles.push_back(base64_of(user + ":" + basic_secret));
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(replies.find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
    }
}

// ---------------------------------------------------------------------------------------------
// POST /api/v1/outbound/connections/{id}/credential/{stage,promote,discard}
// ---------------------------------------------------------------------------------------------

namespace {

std::string credential_path_of(std::int64_t id, const char* operation) {
    return path_of(id, std::string{"/credential/"} + operation);
}

/// The secret the current credential of connection `id` opens to.
std::string current_secret(Harness& h, std::int64_t id) {
    const auto opened = h.pg.store->open_credential(h.stored(id));
    REQUIRE(opened.has_value());
    return text_of(opened->secret());
}

} // namespace

TEST_CASE("outbound connection routes[pg]: a credential is staged, replaced, promoted and "
          "discarded",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    CHECK(current_secret(h, id) == "tok-123456");
    {
        const auto view = json::parse(h.get("/" + std::to_string(id))->body)["data"];
        CHECK(view.at("has_next_credential") == false);
        CHECK(view.at("next_staged_at").is_null());
        CHECK(view.at("next_revision") == 0);
    }
    h.audit.clear();

    // Stage: the revision stays, the counter moves, the current credential is untouched.
    const auto staged = h.call("POST", credential_path_of(id, "stage"),
                               stage_body(h.stored(id), "next-tok-1").dump());
    INFO(staged->body);
    REQUIRE(staged->status == 200);
    CHECK(staged->get_header_value("Cache-Control") == "no-store, private");
    const auto view = json::parse(staged->body)["data"];
    CHECK(view.at("has_next_credential") == true);
    CHECK(view.at("next_staged_at").is_number_integer());
    CHECK(view.at("next_staged_at").get<std::int64_t>() > 0);
    CHECK(view.at("next_revision") == 1);
    CHECK(view.at("revision") == 1);
    CHECK(view.at("has_credential") == true);
    CHECK(json::parse(h.get("/" + std::to_string(id))->body)["data"] == view);
    CHECK(h.stored(id).revision == 1);
    CHECK(current_secret(h, id) == "tok-123456");
    CHECK(h.results("outbound.connection.credential.stage") ==
          std::vector<std::string>{"attempted", "success"});
    for (const auto& row : h.audit) {
        CHECK(row.target_type == "OutboundConnection");
        CHECK(row.target_id == std::to_string(id));
        CHECK(row.detail.find("slug=records") != std::string::npos);
        CHECK(row.detail.find("auth=bearer_static") != std::string::npos);
        CHECK(row.detail.find("revision=1") != std::string::npos);
        CHECK(row.detail.find("next_revision=0") != std::string::npos);
        CHECK(row.detail.find("next-tok-1") == std::string::npos);
    }
    // The success row names the numbers this call committed; the attempted row does not.
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].detail.find("new_revision") == std::string::npos);
    CHECK(h.audit[1].detail.ends_with(" new_revision=1 new_next_revision=1"));

    // A second stage replaces the first; the body's counter is the one it read.
    const auto again = h.call("POST", credential_path_of(id, "stage"),
                              stage_body(h.stored(id), "next-tok-2").dump());
    REQUIRE(again->status == 200);
    CHECK(json::parse(again->body)["data"]["next_revision"] == 2);

    // Promote: the staged value becomes the current one, in the same call both numbers move.
    h.audit.clear();
    const auto promoted =
        h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump());
    INFO(promoted->body);
    REQUIRE(promoted->status == 200);
    const auto after = json::parse(promoted->body)["data"];
    CHECK(after.at("has_next_credential") == false);
    CHECK(after.at("next_staged_at").is_null());
    CHECK(after.at("next_revision") == 3);
    CHECK(after.at("revision") == 2);
    CHECK(current_secret(h, id) == "next-tok-2");
    CHECK(h.results("outbound.connection.credential.promote") ==
          std::vector<std::string>{"attempted", "success"});
    CHECK(h.audit.back().detail.find("revision=1") != std::string::npos);
    CHECK(h.audit.back().detail.find("next_revision=2") != std::string::npos);
    // The stage row's new_next_revision (2) is this row's next_revision: the two rows link.
    CHECK(h.audit.back().detail.ends_with(" new_revision=2 new_next_revision=3"));

    // Discard: the staged value goes without being opened; the current one stays.
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-3").dump())
                ->status == 200);
    h.audit.clear();
    const auto dropped =
        h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump());
    INFO(dropped->body);
    REQUIRE(dropped->status == 200);
    const auto gone = json::parse(dropped->body)["data"];
    CHECK(gone.at("has_next_credential") == false);
    CHECK(gone.at("next_revision") == 5);
    CHECK(gone.at("revision") == 2);
    CHECK(current_secret(h, id) == "next-tok-2");
    CHECK(h.results("outbound.connection.credential.discard") ==
          std::vector<std::string>{"attempted", "success"});
    // A discard body has no revision, so its row names none.
    CHECK(h.audit.back().detail.find(" revision=") == std::string::npos);
    CHECK(h.audit.back().detail.find("next_revision=4") != std::string::npos);
    CHECK(h.audit.back().detail.ends_with(" new_revision=2 new_next_revision=5"));
}

TEST_CASE("outbound connection routes[pg]: stage, promote and discard work on a paused connection",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    REQUIRE(h.call("POST", path_of(id, "/pause"))->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-1").dump())
                ->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
                ->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-2").dump())
                ->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
                ->status == 200);
    CHECK(h.stored(id).paused);
    CHECK(current_secret(h, id) == "next-tok-2");
}

TEST_CASE("outbound connection routes[pg]: the numbers compared are the body's, not the route's "
          "own read",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-1").dump())
                ->status == 200);
    const auto fresh = h.stored(id); // revision 1, next_revision 1

    const auto refused = [&](const char* operation, const json& body) {
        INFO(operation << " " << body.dump());
        h.audit.clear();
        const auto res = h.call("POST", credential_path_of(id, operation), body.dump());
        CHECK(res->status == 409);
        CHECK(message_of(*res) == "the connection has changed since it was read");
        CHECK(reason_of(*res) == "changed");
        CHECK(h.results(std::string{"outbound.connection.credential."} + operation) ==
              std::vector<std::string>{"attempted", "denied"});
        // Nothing moved and the staged value is still there.
        const auto now = h.stored(id);
        CHECK(now.revision == fresh.revision);
        CHECK(now.next_revision == fresh.next_revision);
        CHECK(now.next_staged_at == fresh.next_staged_at);
        CHECK(current_secret(h, id) == "tok-123456");
    };
    // The row is exactly as the route reads it; only the body is stale.
    refused("stage",
            json{{"revision", 9}, {"next_revision", 1}, {"credential", {{"secret", "x-1"}}}});
    refused("stage",
            json{{"revision", 1}, {"next_revision", 0}, {"credential", {{"secret", "x-1"}}}});
    refused("promote", json{{"revision", 9}, {"next_revision", 1}});
    refused("promote", json{{"revision", 1}, {"next_revision", 0}});
    refused("discard", json{{"next_revision", 0}});
    refused("discard", json{{"next_revision", 2}});

    // A caller that read the staged credential, which was then discarded and replaced, acts on
    // the other one only with the new counter.
    REQUIRE(h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
                ->status == 200); // next_revision 2
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-b").dump())
                ->status == 200); // next_revision 3
    CHECK(h.call("POST", credential_path_of(id, "promote"), promote_body(fresh).dump())->status ==
          409);
    CHECK(h.stored(id).revision == 1);
    CHECK(h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
              ->status == 200);
    CHECK(current_secret(h, id) == "next-tok-b");
}

TEST_CASE("outbound connection routes[pg]: nothing staged, an unusable staged value, a scheme "
          "that takes none and an unknown id",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());

    SECTION("promote and discard with nothing staged are 409 and name no cause") {
        for (const char* operation : {"promote", "discard"}) {
            INFO(operation);
            h.audit.clear();
            const auto body = std::string_view{operation} == "promote" ? promote_body(h.stored(id))
                                                                       : discard_body(h.stored(id));
            const auto res = h.call("POST", credential_path_of(id, operation), body.dump());
            CHECK(res->status == 409);
            CHECK(message_of(*res) == "no staged credential");
            CHECK(reason_of(*res) == "next_missing");
            CHECK(h.results(std::string{"outbound.connection.credential."} + operation) ==
                  std::vector<std::string>{"attempted", "denied"});
            CHECK(h.stored(id).next_revision == 0);
        }
    }

    SECTION("a staged value that does not open is one 409, a failure row and an untouched "
            "current credential") {
        REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                       stage_body(h.stored(id), "next-tok-1").dump())
                    ->status == 200);
        // Flip the last byte of the sealed value, so its tag no longer matches.
        pg::PgConn conn{PQconnectdb(h.pg.db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult flipped{
            PQexec(conn.get(), "UPDATE outbound_connection_store.connection SET next_credential = "
                               "set_byte(next_credential, length(next_credential) - 1, "
                               "get_byte(next_credential, length(next_credential) - 1) # 255)")};
        REQUIRE(flipped.ok());
        h.audit.clear();
        const auto res =
            h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump());
        CHECK(res->status == 409);
        CHECK(message_of(*res) == "the staged credential cannot be used; stage it again");
        CHECK(reason_of(*res) == "next_unusable");
        CHECK(h.results("outbound.connection.credential.promote") ==
              std::vector<std::string>{"attempted", "failure"});
        CHECK(h.stored(id).revision == 1);
        CHECK(current_secret(h, id) == "tok-123456");
        // A discard clears the damage without opening it.
        CHECK(h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
                  ->status == 200);
        CHECK_FALSE(h.stored(id).next_staged_at.has_value());
    }

    SECTION("a stage is judged against the stored scheme") {
        auto none = create_body("plain");
        none["auth_scheme"] = "none";
        none.erase("credential");
        const auto none_id = h.create(none);
        h.audit.clear();
        const auto res = h.call("POST", credential_path_of(none_id, "stage"),
                                stage_body(h.stored(none_id), "next-tok-1").dump());
        CHECK(res->status == 400);
        CHECK(message_of(*res) == "auth_scheme none takes no credential");
        CHECK(h.results("outbound.connection.credential.stage") ==
              std::vector<std::string>{"denied"});
        CHECK_FALSE(h.stored(none_id).next_staged_at.has_value());

        // The credential is judged before the numbers: with both wrong the answer is 400, not 409.
        auto both = stage_body(h.stored(none_id), "next-tok-1");
        both["revision"] = h.stored(none_id).revision + 1;
        CHECK(h.call("POST", credential_path_of(none_id, "stage"), both.dump())->status == 400);

        // A secret the scheme does not accept, on an oauth connection with basic client auth.
        const auto oauth_id = h.create(oauth_create_body());
        const auto bad = h.call("POST", credential_path_of(oauth_id, "stage"),
                                stage_body(h.stored(oauth_id), "has space", "client-id-2").dump());
        CHECK(bad->status == 400);
        CHECK(message_of(*bad) == "credential is not valid for this auth_scheme");
        CHECK_FALSE(h.stored(oauth_id).next_staged_at.has_value());
        // The scheme needs a client id as well.
        const auto no_user = h.call("POST", credential_path_of(oauth_id, "stage"),
                                    stage_body(h.stored(oauth_id), "good-secret-2").dump());
        CHECK(no_user->status == 400);
        const auto ok =
            h.call("POST", credential_path_of(oauth_id, "stage"),
                   stage_body(h.stored(oauth_id), "good-secret-2", "client-id-2").dump());
        CHECK(ok->status == 200);
    }

    SECTION("an unknown or oversized id is 404 and a denied row") {
        for (const std::string bad : {"999999", "99999999999999999999999999"}) {
            INFO(bad);
            for (const char* operation : {"stage", "promote", "discard"}) {
                h.audit.clear();
                const std::string_view op{operation};
                const auto body = op == "stage"     ? stage_body(h.stored(id), "next-tok-1")
                                  : op == "promote" ? promote_body(h.stored(id))
                                                    : discard_body(h.stored(id));
                const auto res =
                    h.call("POST", std::string{kBase} + "/" + bad + "/credential/" + operation,
                           body.dump());
                CHECK(res->status == 404);
                CHECK(reason_of(*res) == "not_found");
                REQUIRE(h.audit.size() == 1);
                CHECK(h.audit[0].result == "denied");
            }
        }
    }
}

TEST_CASE(
    "outbound connection routes[pg]: a refused body writes one denied row and changes nothing",
    "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    struct Bad {
        const char* operation;
        std::string body;
    };
    const std::vector<Bad> bad{
        {"stage", ""},
        {"stage", "not json"},
        {"stage", R"({"revision":1,"next_revision":0})"},
        {"stage", R"({"revision":1,"next_revision":0,"credential":{"secret":"zzz-marker"},"x":1})"},
        {"stage", R"({"revision":1,"next_revision":0,"credential":{"secret":"zzz-marker","x":1}})"},
        {"stage", R"({"revision":0,"next_revision":0,"credential":{"secret":"zzz-marker"}})"},
        {"stage", R"({"revision":1,"next_revision":-1,"credential":{"secret":"zzz-marker"}})"},
        {"promote", R"({"revision":1})"},
        {"promote", R"({"revision":1,"next_revision":0,"credential":{"secret":"zzz-marker"}})"},
        {"discard", R"({"revision":1,"next_revision":0})"},
        {"discard", R"({"next_revision":"0"})"},
    };
    for (const auto& b : bad) {
        INFO(b.operation << " " << b.body);
        h.audit.clear();
        const auto res = h.call("POST", credential_path_of(id, b.operation), b.body);
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "bad_body");
        CHECK(res->body.find("zzz-marker") == std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail.find("reason=bad_body") != std::string::npos);
        CHECK(h.audit[0].detail.find("zzz-marker") == std::string::npos);
        CHECK(h.stored(id).next_revision == 0);
    }
    // A body over the cap is refused before it is read, with no row.
    h.audit.clear();
    const auto huge = h.call("POST", credential_path_of(id, "stage"),
                             std::string(kConnectionBodyMaxBytes + 1, 'a'));
    CHECK(huge->status == 413);
    CHECK(reason_of(*huge) == "body_too_large");
    CHECK(h.audit.empty());
}

TEST_CASE("outbound connection routes[pg]: a replace says on its success row when it drops a "
          "staged credential",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const auto stage = [&](const char* secret) {
        REQUIRE(
            h.call("POST", credential_path_of(id, "stage"), stage_body(h.stored(id), secret).dump())
                ->status == 200);
    };

    // A replace that keeps the credential keeps the staged one and says nothing.
    stage("next-tok-1");
    h.audit.clear();
    auto keep = replace_body(h.stored(id));
    keep["allowed_definitions"] = json::array({{{"pack", "other_api"}, {"definition_id", "ping"}}});
    const auto kept = h.call("PUT", path_of(id), keep.dump());
    REQUIRE(kept->status == 200);
    CHECK(json::parse(kept->body)["data"]["has_next_credential"] == true);
    REQUIRE(h.results("outbound.connection.update").size() == 2);
    CHECK(h.audit.back().detail.find("staged_credential") == std::string::npos);

    // A replace that sends a credential drops the staged one: the attempted row cannot know, the
    // success row says so, and the reply shows nothing staged.
    h.audit.clear();
    auto replace = replace_body(h.stored(id));
    replace["credential"] = {{"secret", "tok-654321"}};
    const auto dropped = h.call("PUT", path_of(id), replace.dump());
    REQUIRE(dropped->status == 200);
    const auto view = json::parse(dropped->body)["data"];
    CHECK(view.at("has_next_credential") == false);
    CHECK(view.at("next_staged_at").is_null());
    CHECK(view.at("next_revision") == 2);
    REQUIRE(h.audit.size() == 2);
    CHECK(h.audit[0].result == "attempted");
    CHECK(h.audit[0].detail.find("staged_credential") == std::string::npos);
    CHECK(h.audit[1].result == "success");
    CHECK(h.audit[1].detail.find("staged_credential=dropped") != std::string::npos);
    CHECK(h.audit[1].detail.find("tok-654321") == std::string::npos);

    // With nothing staged, a credential replace says nothing about one.
    h.audit.clear();
    replace = replace_body(h.stored(id));
    replace["credential"] = {{"secret", "tok-777777"}};
    REQUIRE(h.call("PUT", path_of(id), replace.dump())->status == 200);
    CHECK(h.audit.back().detail.find("staged_credential") == std::string::npos);
}

// ---------------------------------------------------------------------------------------------
// Refusals and faults of the credential routes, and the reply under a competing write.
// ---------------------------------------------------------------------------------------------

namespace {

constexpr const char* kConnectionTable = "outbound_connection_store.connection";

std::string where_id_of(std::int64_t id) {
    return " WHERE id = " + std::to_string(id);
}

/// The first column of the first row of `sql`, on a connection of its own ("" for no row or NULL).
std::string raw_value(const std::string& dsn, const std::string& sql) {
    pg::PgConn conn{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
    pg::PgResult res{PQexec(conn.get(), sql.c_str())};
    INFO(sql << " -> " << PQerrorMessage(conn.get()));
    REQUIRE(res.ok());
    return PQntuples(res.get()) > 0 ? std::string{PQgetvalue(res.get(), 0, 0)} : std::string{};
}

void raw_exec(const std::string& dsn, const std::string& sql) {
    (void)raw_value(dsn, sql);
}

std::string credential_hex_of(const std::string& dsn, std::int64_t id) {
    return raw_value(dsn, std::string{"SELECT encode(credential, 'hex') FROM "} + kConnectionTable +
                              where_id_of(id));
}

std::string staged_hex_of(const std::string& dsn, std::int64_t id) {
    return raw_value(dsn, std::string{"SELECT encode(next_credential, 'hex') FROM "} +
                              kConnectionTable + where_id_of(id));
}

/// Wait, at most 10 s of real time, until `n` backends of this database wait for a lock.
bool lock_waiters_reach(const std::string& dsn, int n) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;) {
        if (std::stoi(raw_value(dsn, "SELECT count(*) FROM pg_stat_activity WHERE datname = "
                                     "current_database() AND wait_event_type = 'Lock'")) >= n)
            return true;
        if (std::chrono::steady_clock::now() >= end)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

/// Wait, at most `limit`, for the statement sent on `conn` with PQsendQuery; true when it
/// completed without an error.
bool finish_async(PGconn* conn, std::chrono::seconds limit) {
    const auto end = std::chrono::steady_clock::now() + limit;
    for (;;) {
        if (PQconsumeInput(conn) == 0)
            return false;
        if (PQisBusy(conn) == 0)
            break;
        if (std::chrono::steady_clock::now() >= end)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    pg::PgResult res{PQgetResult(conn)};
    const bool ok = res.ok();
    while (pg::PgResult more{PQgetResult(conn)}) {}
    return ok;
}

/// A deferred trigger that makes the COMMIT of any write that moves next_revision fail, after
/// every statement of that write succeeded.
void fail_commits_that_move_next_revision(const std::string& dsn) {
    raw_exec(dsn, "CREATE FUNCTION public.commit_fails() RETURNS trigger LANGUAGE plpgsql AS "
                  "$$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$");
    raw_exec(dsn, std::string{"CREATE CONSTRAINT TRIGGER commit_fails AFTER UPDATE ON "} +
                      kConnectionTable +
                      " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.next_revision IS "
                      "DISTINCT FROM OLD.next_revision) EXECUTE FUNCTION public.commit_fails()");
}

} // namespace

TEST_CASE("outbound connection routes[pg]: a stage on a connection whose current credential is not "
          "sealed for its destination is 409 current_unusable and stages nothing",
          "[pg][outbound_connection_routes][security][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string dsn = h.pg.db->dsn();
    raw_exec(dsn, std::string{"UPDATE "} + kConnectionTable + " SET host = 'other.example.com'" +
                      where_id_of(id));
    const auto current = credential_hex_of(dsn, id);
    h.audit.clear();

    const auto res = h.call("POST", credential_path_of(id, "stage"),
                            stage_body(h.stored(id), "next-tok-1").dump());
    INFO(res->body);
    CHECK(res->status == 409);
    CHECK(message_of(*res) == "the current credential cannot be used for the destination this "
                              "connection names; nothing was staged");
    CHECK(reason_of(*res) == "current_unusable");
    const auto error = json::parse(res->body)["error"];
    CHECK(error.value("retry_after_ms", json{}).is_null());
    CHECK(error.at("remediation")
              .get<std::string>()
              .find("replace the connection with its "
                    "credential") != std::string::npos);
    CHECK(h.results("outbound.connection.credential.stage") ==
          std::vector<std::string>{"attempted", "failure"});
    CHECK(h.audit.back().detail.find("reason=current_unusable") != std::string::npos);
    CHECK(json::parse(h.get("/" + std::to_string(id))->body)["data"]["has_next_credential"] ==
          false);
    CHECK(h.stored(id).next_revision == 0);
    CHECK(credential_hex_of(dsn, id) == current);

    // A replace that sends the credential seals it for the destination the row names, and a stage
    // and a promote then work.
    auto replace = replace_body(h.stored(id));
    replace["credential"] = {{"secret", "tok-654321"}};
    REQUIRE(h.call("PUT", path_of(id), replace.dump())->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-2").dump())
                ->status == 200);
    REQUIRE(h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
                ->status == 200);
    CHECK(current_secret(h, id) == "next-tok-2");
}

TEST_CASE("outbound connection routes[pg]: the credential routes refuse an unauthenticated caller "
          "and a busy KEK operation, and a bearer secret is judged before the numbers",
          "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string stage_action = "outbound.connection.credential.stage";

    SECTION("unauthenticated") {
        const auto rows_before = h.audit.size();
        h.authenticated = false;
        for (const char* operation : {"stage", "promote", "discard"}) {
            INFO(operation);
            const std::string_view op{operation};
            const auto body = op == "stage"     ? stage_body(h.stored(id), "next-tok-1")
                              : op == "promote" ? promote_body(h.stored(id))
                                                : discard_body(h.stored(id));
            CHECK(h.call("POST", credential_path_of(id, operation), body.dump())->status == 401);
        }
        CHECK(h.audit.size() == rows_before); // no row for a caller nobody knows
        check_unchanged(h, id);
    }

    SECTION("a KEK operation is running") {
        REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                       stage_body(h.stored(id), "next-tok-1").dump())
                    ->status == 200);
        const auto before = h.stored(id);
        pg::PgConn kek{PQconnectdb(h.pg.db->dsn().c_str())};
        REQUIRE(PQstatus(kek.get()) == CONNECTION_OK);
        REQUIRE(yuzu::server::detail::try_lock_kek_op(kek.get()) ==
                yuzu::server::detail::KekOpLockAttempt::kAcquired);
        std::optional<yuzu::server::detail::KekOpLockGuard> held;
        held.emplace(kek.get());

        const auto busy = [&](const char* operation, const json& body) {
            INFO(operation);
            h.audit.clear();
            const auto res = h.call("POST", credential_path_of(id, operation), body.dump());
            CHECK(res->status == 503);
            CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
            CHECK(reason_of(*res) == "store_unavailable");
            CHECK(h.results(std::string{"outbound.connection.credential."} + operation) ==
                  std::vector<std::string>{"attempted", "failure"});
            const auto now = h.stored(id);
            CHECK(now.revision == before.revision);
            CHECK(now.next_revision == before.next_revision);
        };
        busy("stage", stage_body(before, "next-tok-2"));
        busy("promote", promote_body(before));
        // A discard seals nothing and takes no part in the operation.
        CHECK(h.call("POST", credential_path_of(id, "discard"), discard_body(before).dump())
                  ->status == 200);
        held.reset();
        CHECK(h.call("POST", credential_path_of(id, "stage"),
                     stage_body(h.stored(id), "next-tok-3").dump())
                  ->status == 200);
    }

    SECTION("a secret the scheme refuses is 400 even with stale numbers") {
        auto both = stage_body(h.stored(id), "has space");
        both["revision"] = h.stored(id).revision + 1;
        h.audit.clear();
        const auto res = h.call("POST", credential_path_of(id, "stage"), both.dump());
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "bad_credential");
        CHECK(h.results(stage_action) == std::vector<std::string>{"denied"});
        check_unchanged(h, id);
    }
}

TEST_CASE(
    "outbound connection routes[pg]: a commit that fails on a stage or a promote is 503 db_error "
    "and changes nothing",
    "[pg][outbound_connection_routes][outbound_rotation]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string dsn = h.pg.db->dsn();
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), "next-tok-1").dump())
                ->status == 200);
    const auto before = h.stored(id);
    const auto current = credential_hex_of(dsn, id);
    const auto staged = staged_hex_of(dsn, id);
    fail_commits_that_move_next_revision(dsn);

    const auto failed = [&](const char* operation, const json& body) {
        INFO(operation);
        h.audit.clear();
        const auto res = h.call("POST", credential_path_of(id, operation), body.dump());
        INFO(res->body);
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "db_error");
        CHECK(h.results(std::string{"outbound.connection.credential."} + operation) ==
              std::vector<std::string>{"attempted", "failure"});
        CHECK(h.audit.back().detail.find("reason=db_error") != std::string::npos);
        const auto now = h.stored(id);
        CHECK(now.revision == before.revision);
        CHECK(now.next_revision == before.next_revision);
        CHECK(credential_hex_of(dsn, id) == current);
        CHECK(staged_hex_of(dsn, id) == staged);
    };
    failed("stage", stage_body(before, "next-tok-2")); // over a staged value
    failed("promote", promote_body(before));

    raw_exec(dsn, std::string{"DROP TRIGGER commit_fails ON "} + kConnectionTable);
    REQUIRE(h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
                ->status == 200);
    CHECK(current_secret(h, id) == "next-tok-1");
}

TEST_CASE("outbound connection routes[pg]: a stage answers with the numbers it committed, whatever "
          "another write does before the connection is read back",
          "[pg][outbound_connection_routes][security][outbound_rotation]") {
    // The audit hook of the harness runs at the attempted row (before the store is called) and at
    // the success row (after the connection was read back), never between the commit and the read
    // back, so it cannot place a write there. The place is found with database locks:
    //   1. a session holds the row, and the stage waits for it at its row lock;
    //   2. a second session asks for the table in ACCESS EXCLUSIVE mode and queues;
    //   3. the first session commits. The stage holds a table lock that the queued request waits
    //      for, so it is served first: it writes, commits and releases;
    //   4. the second session is granted the table. The read back of the stage asks for the table
    //      after the second session queued, so it waits behind it. The second session writes what
    //      the case names and commits, and only then is the connection read back.
    // No production seam is used.
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string dsn = h.pg.db->dsn();
    const std::string row = where_id_of(id);
    const std::string table = kConnectionTable;
    // The blob another caller's stage would have written: staged once, read raw, discarded.
    REQUIRE(
        h.call("POST", credential_path_of(id, "stage"), stage_body(h.stored(id), "b-secret").dump())
            ->status == 200);
    const auto others_blob = staged_hex_of(dsn, id);
    REQUIRE_FALSE(others_blob.empty());
    REQUIRE(h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
                ->status == 200);
    const auto current = credential_hex_of(dsn, id);
    REQUIRE(h.stored(id).revision == 1);
    REQUIRE(h.stored(id).next_revision == 2);

    std::string competing_sql;
    bool read_fails = false;
    bool others_stage = false;
    SECTION("another caller stages") {
        others_stage = true;
        competing_sql = "UPDATE " + table + " SET next_credential = decode('" + others_blob +
                        "', 'hex'), next_staged_at = (EXTRACT(EPOCH FROM now()))::bigint, "
                        "next_revision = next_revision + 1" +
                        row;
    }
    SECTION("a replace that keeps the credential lands") {
        competing_sql = "UPDATE " + table + " SET revision = revision + 1" + row;
    }
    SECTION("the read back fails") {
        read_fails = true;
        competing_sql = "ALTER TABLE outbound_connection_store.connection_oauth RENAME TO "
                        "connection_oauth_hidden";
    }

    h.audit.clear();
    std::unique_ptr<httplib::Response> reply;
    const std::string path = credential_path_of(id, "stage");
    const std::string body = stage_body(h.stored(id), "a-secret").dump();
    // Joined after the sessions below are closed, so that a failed check ends the stage.
    std::jthread stager;
    pg::PgConn holder{PQconnectdb(dsn.c_str())};
    pg::PgConn queued{PQconnectdb(dsn.c_str())};
    REQUIRE(PQstatus(holder.get()) == CONNECTION_OK);
    REQUIRE(PQstatus(queued.get()) == CONNECTION_OK);
    REQUIRE(pg::PgResult{PQexec(holder.get(), "BEGIN")}.ok());
    const std::string lock_row = "SELECT 1 FROM " + table + row + " FOR UPDATE";
    REQUIRE(pg::PgResult{PQexec(holder.get(), lock_row.c_str())}.ok());
    stager = std::jthread([&] { reply = h.sink.dispatch("POST", path, body); });
    REQUIRE(lock_waiters_reach(dsn, 1)); // the stage waits for the row
    REQUIRE(pg::PgResult{PQexec(queued.get(), "BEGIN")}.ok());
    const std::string lock_table = "LOCK TABLE " + table + " IN ACCESS EXCLUSIVE MODE";
    REQUIRE(PQsendQuery(queued.get(), lock_table.c_str()) == 1);
    REQUIRE(lock_waiters_reach(dsn, 2)); // and the second session queues for the table
    REQUIRE(pg::PgResult{PQexec(holder.get(), "COMMIT")}.ok());
    REQUIRE(finish_async(queued.get(), std::chrono::seconds(20))); // the stage has committed
    REQUIRE(pg::PgResult{PQexec(queued.get(), competing_sql.c_str())}.ok());
    REQUIRE(pg::PgResult{PQexec(queued.get(), "COMMIT")}.ok());
    stager.join();
    if (read_fails)
        raw_exec(dsn, "ALTER TABLE outbound_connection_store.connection_oauth_hidden RENAME TO "
                      "connection_oauth");

    // The reply holds the numbers this stage committed (revision 1, next_revision 3), and only
    // them: nothing of what the other write changed.
    REQUIRE(reply);
    INFO(reply->body);
    CHECK(reply->status == 200);
    const auto data = json::parse(reply->body)["data"];
    CHECK(data == json{{"id", id}, {"revision", 1}, {"next_revision", 3}});
    CHECK(h.results("outbound.connection.credential.stage") ==
          std::vector<std::string>{"attempted", "success"});
    CHECK(h.audit.back().detail.ends_with(" new_revision=1 new_next_revision=3"));

    // A promote with the numbers of the reply.
    const auto promote =
        h.call("POST", credential_path_of(id, "promote"),
               json{{"revision", data.at("revision")}, {"next_revision", data.at("next_revision")}}
                   .dump());
    INFO(promote->body);
    if (read_fails) {
        // Nothing else was written, so the numbers are still current and the secret of this stage
        // is promoted.
        CHECK(promote->status == 200);
        CHECK(current_secret(h, id) == "a-secret");
    } else {
        CHECK(promote->status == 409);
        CHECK(reason_of(*promote) == "changed");
        CHECK(credential_hex_of(dsn, id) == current);
        if (others_stage)
            CHECK(staged_hex_of(dsn, id) == others_blob);
    }
}

TEST_CASE("outbound connection routes[pg]: T-LEAK no staged or promoted secret in a reply, audit "
          "row or log",
          "[pg][outbound_connection_routes][security][outbound_rotation]") {
    LogCapture logs;
    Harness h;
    h.start();
    const std::string user = "leak user+name";
    const std::string old_secret = "Old+S3cret/value==&?";
    const std::string staged_secret = "Basic S3cret/with space&=?%";
    const std::string second_secret = "Next+S3cret/value==&?";

    std::string replies;
    const auto send = [&](const std::string& method, const std::string& path,
                          const std::string& body = {}) {
        auto res = h.call(method, path, body);
        replies += res->body + "\n";
        for (const auto& [name, value] : res->headers)
            replies += name + ": " + value + "\n";
        return res;
    };

    auto body = create_body("leak_rotate");
    body["auth_scheme"] = "basic";
    body["credential"] = {{"user", user}, {"secret", old_secret}};
    const auto made = send("POST", kBase, body.dump());
    REQUIRE(made->status == 201);
    const auto id = json::parse(made->body)["data"]["id"].get<std::int64_t>();

    CHECK(send("POST", credential_path_of(id, "stage"),
               stage_body(h.stored(id), staged_secret, user).dump())
              ->status == 200);
    // Refusals after a credential was read: a stale number, a body with an extra key.
    CHECK(
        send(
            "POST", credential_path_of(id, "stage"),
            stage_body(h.stored(id), second_secret, user).dump().replace(1, 0, R"("revision":99,)"))
            ->status == 400); // a repeated key
    auto stale = stage_body(h.stored(id), second_secret, user);
    stale["next_revision"] = 7;
    CHECK(send("POST", credential_path_of(id, "stage"), stale.dump())->status == 409);
    auto extra = stage_body(h.stored(id), second_secret, user);
    extra["other"] = {{"secret", second_secret}};
    CHECK(send("POST", credential_path_of(id, "stage"), extra.dump())->status == 400);
    CHECK(send("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
              ->status == 200);
    CHECK(send("POST", credential_path_of(id, "stage"),
               stage_body(h.stored(id), second_secret, user).dump())
              ->status == 200);
    CHECK(send("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
              ->status == 200);
    send("GET", path_of(id));
    send("GET", kBase);

    std::string audit;
    for (const auto& row : h.audit)
        audit += row.line() + "\n";
    REQUIRE(replies.find("leak_rotate") != std::string::npos); // the scan reads replies
    REQUIRE(audit.find("outbound.connection.credential.promote") != std::string::npos);

    std::vector<std::string> needles{user, old_secret, staged_secret, second_secret};
    for (std::size_t i = 0; i < 4; ++i) {
        const std::string raw = needles[i];
        needles.push_back(base64_of(raw));
        needles.push_back(url_encoded_of(raw));
        needles.push_back(hex_of(raw));
    }
    needles.push_back(base64_of(user + ":" + staged_secret));
    needles.push_back(base64_of(user + ":" + second_secret));
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(replies.find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
    }
}

// ---------------------------------------------------------------------------------------------
// GET /api/v1/outbound/connections/health: no store and no Postgres. The report comes from a fake
// HealthFn, so only the route's own gates, answers and headers are under test.
// ---------------------------------------------------------------------------------------------

namespace {

/// Two connections, one of each shape the route has to carry: a held one on a known circuit and a
/// paused one with nothing queued.
HealthReport sample_health_report() {
    HealthReport report;
    report.circuit_known = true;
    ConnectionHealth held;
    held.id = 1;
    held.slug = "records";
    held.origin = "https://records.example.com:443";
    held.auth_scheme = "basic";
    held.queue.pending = 2;
    held.queue.needs_resolution = 3;
    held.circuit.known = true;
    held.circuit.state = CircuitState::Closed;
    held.health = Health::NeedsResolution;
    ConnectionHealth paused;
    paused.id = 2;
    paused.slug = "other";
    paused.origin = "https://other.example.com:8443";
    paused.auth_scheme = "none";
    paused.paused = true;
    paused.circuit.known = true;
    paused.circuit.state = CircuitState::Closed;
    paused.health = Health::Paused;
    report.connections = {held, paused};
    return report;
}

struct HealthHarness {
    bool authenticated{true};
    bool wire_auth{true};
    bool wire_health{true};
    std::string mcp_tier;
    std::optional<std::string> denied_securable; // perm_fn refuses this securable
    std::vector<std::string> calls;              // "auth", then each "Securable:Operation"
    int health_calls{0};
    std::optional<ConnectionError> health_error;
    std::vector<AuditRow> audit;
    HealthReport report{sample_health_report()};

    OutboundConnectionRoutes routes;
    TestRouteSink sink; // after the route owner

    void start() {
        OutboundConnectionRoutes::Deps deps;
        if (wire_auth) {
            deps.auth_fn = [this](const httplib::Request&,
                                  httplib::Response& res) -> std::optional<auth::Session> {
                calls.push_back("auth");
                if (!authenticated) {
                    res.status = 401;
                    return std::nullopt;
                }
                auth::Session s;
                s.username = "alice";
                s.role = auth::Role::admin;
                s.mcp_tier = mcp_tier;
                return s;
            };
            deps.perm_fn = [this](const httplib::Request&, httplib::Response& res,
                                  const std::string& type, const std::string& op) {
                calls.push_back(type + ":" + op);
                if (denied_securable && *denied_securable == type) {
                    res.status = 403;
                    res.set_content(R"({"error":{"code":403,"message":"no"}})", "application/json");
                    return false;
                }
                return true;
            };
        }
        deps.audit_fn = [this](const httplib::Request&, const std::string& action,
                               const std::string& result, const std::string& type,
                               const std::string& id, const std::string& detail) {
            audit.push_back({action, result, type, id, detail});
            return true;
        };
        if (wire_health) {
            deps.health_fn = [this]() -> std::expected<HealthReport, ConnectionError> {
                ++health_calls;
                if (health_error)
                    return std::unexpected(*health_error);
                return report;
            };
        }
        routes.register_routes(sink, std::move(deps));
    }

    std::unique_ptr<httplib::Response> get(const std::string& path = "/health") {
        auto res = sink.dispatch("GET", kBase + path, {});
        REQUIRE(res);
        return res;
    }
};

const std::vector<std::string> kHealthGates{"auth", "OutboundConnection:Read",
                                            "OutboundRequestAll:Read"};

} // namespace

TEST_CASE("outbound connection health route: both reads, in order, then the closure",
          "[outbound_connection_routes][outbound_connection_health]") {
    HealthHarness h;
    h.start();
    const auto res = h.get();
    INFO(res->body);
    REQUIRE(res->status == 200);
    CHECK(h.calls == kHealthGates);
    CHECK(h.health_calls == 1);
    CHECK(res->get_header_value("Cache-Control") == "no-store, private");
    CHECK(h.audit.empty()); // a read writes no audit row
    const auto body = json::parse(res->body);
    CHECK(body.at("meta").at("api_version") == "v1");
    // The REST body is the shared view, so the REST route, the MCP tool and the panel cannot
    // disagree.
    CHECK(body.at("data") == health_json(h.report));
    REQUIRE(body.at("data").at("connections").is_array());
    CHECK(body.at("data").at("connections").size() == 2);
    CHECK(body.at("data").at("connections").at(0).at("auth_scheme") == "basic");
    CHECK(body.at("data").at("connections").at(1).at("auth_scheme") == "none");
}

TEST_CASE("outbound connection health route: a refusal at either gate reads nothing",
          "[outbound_connection_routes][outbound_connection_health]") {
    SECTION("unauthenticated") {
        HealthHarness h;
        h.authenticated = false;
        h.start();
        CHECK(h.get()->status == 401);
        CHECK(h.calls == std::vector<std::string>{"auth"});
        CHECK(h.health_calls == 0);
    }
    SECTION("no OutboundConnection:Read: the request read is not even asked") {
        HealthHarness h;
        h.denied_securable = "OutboundConnection";
        h.start();
        CHECK(h.get()->status == 403);
        CHECK(h.calls == std::vector<std::string>{"auth", "OutboundConnection:Read"});
        CHECK(h.health_calls == 0);
    }
    SECTION("no OutboundRequestAll:Read: the counts cover every submitter, so it refuses") {
        HealthHarness h;
        h.denied_securable = "OutboundRequestAll";
        h.start();
        const auto res = h.get();
        CHECK(res->status == 403);
        CHECK(h.calls == kHealthGates);
        CHECK(h.health_calls == 0);
        CHECK(res->body.find("connections") == std::string::npos);
    }
}

TEST_CASE("outbound connection health route: OutboundRequest:Read is not asked, so refusing it "
          "changes nothing",
          "[outbound_connection_routes][outbound_connection_health]") {
    HealthHarness h;
    h.denied_securable = "OutboundRequest";
    h.start();
    CHECK(h.get()->status == 200);
    CHECK(h.calls == kHealthGates);
    CHECK(h.health_calls == 1);
}

TEST_CASE("outbound connection health route: an unwired gate or closure, or a failed read, is 503",
          "[outbound_connection_routes][outbound_connection_health]") {
    SECTION("no auth or permission gate") {
        HealthHarness h;
        h.wire_auth = false;
        h.start();
        CHECK(h.get()->status == 503);
        CHECK(h.health_calls == 0);
    }
    SECTION("no health closure") {
        HealthHarness h;
        h.wire_health = false;
        h.start();
        const auto res = h.get();
        CHECK(res->status == 503);
        CHECK(h.calls == kHealthGates); // refused after the gates, never before
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
    }
    SECTION("a read that fails fails the whole answer") {
        HealthHarness h;
        h.health_error = ConnectionError::DbError;
        h.start();
        const auto res = h.get();
        CHECK(res->status == 503);
        CHECK(json::parse(res->body)["error"]["retry_after_ms"] == 5000);
        CHECK(res->body.find("\"connections\"") == std::string::npos);
        CHECK(h.audit.empty());
    }
}

TEST_CASE("outbound connection health route: an MCP-tier session may read, like the other reads",
          "[outbound_connection_routes][outbound_connection_health]") {
    HealthHarness h;
    h.mcp_tier = "readonly";
    h.start();
    CHECK(h.get()->status == 200);
    CHECK(h.health_calls == 1);
}

TEST_CASE("outbound connection health route: the literal segment is not an id",
          "[outbound_connection_routes][outbound_connection_health]") {
    HealthHarness h;
    h.start();
    CHECK(h.get("/health")->status == 200);
    CHECK(h.health_calls == 1);
    // A numeric segment still goes to the connection read, which has no store here.
    CHECK(h.get("/1")->status == 503);
    CHECK(h.health_calls == 1);
}

TEST_CASE("outbound connection health route: the reply names no credential, key or path prefix",
          "[outbound_connection_routes][outbound_connection_health]") {
    HealthHarness h;
    h.start();
    const auto res = h.get();
    REQUIRE(res->status == 200);
    for (const char* word : {"credential", "secret", "path_prefix", "api_key", "has_credential"}) {
        INFO(word);
        CHECK(res->body.find(word) == std::string::npos);
    }
}

TEST_CASE("outbound connection routes[pg]: an oauth connection is created, read and replaced",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();

    const auto made = h.call("POST", kBase, oauth_create_body().dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    const auto data = json::parse(made->body)["data"];
    const auto id = data.at("id").get<std::int64_t>();
    CHECK(data.at("auth_scheme") == "oauth2_client_credentials");
    CHECK(data.at("has_credential") == true);
    const json expected_oauth = {
        {"token_host", "auth.example.com"},
        {"token_port", 443},
        {"token_path", "/oauth/token"},
        {"client_auth", "basic"},
        {"scope", "read write"},
        {"extra_fields", json::array({{{"name", "audience"}, {"value", "records"}}})}};
    CHECK(data.at("oauth") == expected_oauth);
    for (const auto* key : {"user", "client_id", "secret", "client_secret", "token"})
        CHECK_FALSE(data.contains(key));
    CHECK(h.stored(id).spec.oauth.token_host == "auth.example.com");
    CHECK(h.stored(id).spec.oauth.extra == std::vector<OAuthField>{{"audience", "records"}});

    // Both names were judged: the connection host and the token host, once each.
    CHECK(h.looked_up == std::vector<std::string>{"records.example.com", "auth.example.com"});

    // The attempted and the success row name the token origin and style, not the scope or fields.
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit) {
        CHECK(row.detail.find("auth=oauth2_client_credentials") != std::string::npos);
        CHECK(row.detail.find("token_url=https://auth.example.com:443") != std::string::npos);
        CHECK(row.detail.find("client_auth=basic") != std::string::npos);
        CHECK(row.detail.find("read write") == std::string::npos);
        CHECK(row.detail.find("audience") == std::string::npos);
        CHECK(row.detail.find("client-id-1") == std::string::npos);
    }

    const auto one = h.get("/" + std::to_string(id));
    CHECK(json::parse(one->body)["data"] == data);
    const auto all = json::parse(h.get()->body)["data"];
    CHECK(all.at("connections").at(0).at("oauth") == expected_oauth);

    // A replace that repeats the settings keeps the client and looks nothing up.
    h.looked_up.clear();
    auto replace = oauth_replace_body(h.stored(id));
    replace["oauth"]["scope"] = "read";
    const auto put = h.call("PUT", path_of(id), replace.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK(json::parse(put->body)["data"]["oauth"]["scope"] == "read");
    CHECK(h.looked_up.empty());
    CHECK(h.audit.back().detail.find("credential=kept") != std::string::npos);
}

TEST_CASE("outbound connection routes[pg]: a token host equal to the host is judged once",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();
    auto body = oauth_create_body();
    body["oauth"].erase("token_host");
    const auto id = h.create(body);
    CHECK(h.stored(id).spec.oauth.token_host == "records.example.com");
    CHECK(h.stored(id).spec.oauth.token_port == 443);
    CHECK(h.looked_up == std::vector<std::string>{"records.example.com"});
}

TEST_CASE("outbound connection routes[pg]: the token host is judged like the host on create",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();

    h.answers_by_name["auth.example.com"] = {"10.0.0.5"};
    const auto private_name = h.call("POST", kBase, oauth_create_body().dump());
    CHECK(private_name->status == 400);
    CHECK(message_of(*private_name) ==
          "destination refused: the token host must be a public address that is not one of this "
          "server's own");
    CHECK(private_name->body.find("10.0.0.5") == std::string::npos);
    CHECK(h.count() == 0);
    CHECK(h.results("outbound.connection.create") == std::vector<std::string>{"denied"});
    CHECK(h.audit.back().detail.find("reason=token_destination_refused") != std::string::npos);

    auto literal = oauth_create_body();
    literal["oauth"]["token_host"] = "10.0.0.9";
    h.looked_up.clear();
    CHECK(h.call("POST", kBase, literal.dump())->status == 400);
    CHECK(h.count() == 0);

    // The token host answers nothing while the connection host resolves.
    h.answers_by_name["auth.example.com"] = {};
    const auto unresolved = h.call("POST", kBase, oauth_create_body().dump());
    CHECK(unresolved->status == 400);
    CHECK(message_of(*unresolved) == "the token host did not resolve to a public address");
    CHECK(h.count() == 0);

    // A connection host that is refused is answered before the token host is asked about.
    h.answers_by_name["records.example.com"] = {"10.0.0.7"};
    h.looked_up.clear();
    CHECK(h.call("POST", kBase, oauth_create_body().dump())->status == 400);
    CHECK(h.looked_up == std::vector<std::string>{"records.example.com"});
    CHECK(h.count() == 0);
}

TEST_CASE("outbound connection routes[pg]: a replace judges the token host only when it moves",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();
    const auto id = h.create(oauth_create_body());
    h.looked_up.clear();

    // An unchanged token host is not looked up again, so an outage blocks no replace that keeps it.
    h.answer_status = net::ResolveStatus::kNotFound;
    h.answers = {};
    auto same = oauth_replace_body(h.stored(id));
    same["oauth"]["extra_fields"] = json::array();
    CHECK(h.call("PUT", path_of(id), same.dump())->status == 200);
    CHECK(h.looked_up.empty());

    // A moved token host is looked up, and a refusal changes nothing.
    auto moved = oauth_replace_body(h.stored(id));
    moved["oauth"]["token_host"] = "auth2.example.com";
    moved["credential"] = {{"user", "client-id-1"}, {"secret", "client-secret-value"}};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 400);
    CHECK(h.looked_up == std::vector<std::string>{"auth2.example.com"});
    CHECK(h.stored(id).spec.oauth.token_host == "auth.example.com");
    CHECK(h.stored(id).revision == 2);

    h.answer_status = net::ResolveStatus::kOk;
    h.answers = {"93.184.216.34"};
    h.looked_up.clear();
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 200);
    CHECK(h.looked_up == std::vector<std::string>{"auth2.example.com"});
    CHECK(h.stored(id).spec.oauth.token_host == "auth2.example.com");

    // Moving the connection host and the token host to one new name looks it up once.
    auto both = oauth_replace_body(h.stored(id));
    both["host"] = "new.example.com";
    both["oauth"]["token_host"] = "new.example.com";
    both["credential"] = {{"user", "client-id-1"}, {"secret", "client-secret-value"}};
    h.looked_up.clear();
    CHECK(h.call("PUT", path_of(id), both.dump())->status == 200);
    CHECK(h.looked_up == std::vector<std::string>{"new.example.com"});
}

TEST_CASE("outbound connection routes[pg]: a replace that moves the token endpoint demands the "
          "credential",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();
    const auto id = h.create(oauth_create_body());
    auto moved = oauth_replace_body(h.stored(id));
    moved["oauth"]["token_path"] = "/other/token";
    const auto refused = h.call("PUT", path_of(id), moved.dump());
    CHECK(refused->status == 400);
    CHECK(message_of(*refused) == "credential is required");
    CHECK(h.stored(id).spec.oauth.token_path == "/oauth/token");
    CHECK(h.stored(id).revision == 1);
    moved["credential"] = {{"user", "client-id-1"}, {"secret", "client-secret-value"}};
    CHECK(h.call("PUT", path_of(id), moved.dump())->status == 200);
    CHECK(h.stored(id).spec.oauth.token_path == "/other/token");
    CHECK(h.audit.back().detail.find("credential=set") != std::string::npos);
}

TEST_CASE("outbound connection routes[pg]: a move to basic client authentication re-sends the "
          "credential",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();
    auto form = oauth_create_body();
    form["oauth"]["client_auth"] = "form";
    form["credential"] = {{"user", "client+id/1"}, {"secret", "S3cret+/Value==&?"}};
    const auto id = h.create(form);

    auto basic = oauth_replace_body(h.stored(id));
    basic["oauth"]["client_auth"] = "basic";
    h.looked_up.clear();
    const auto refused = h.call("PUT", path_of(id), basic.dump());
    CHECK(refused->status == 400);
    CHECK(message_of(*refused) == "credential is required");
    CHECK(h.looked_up.empty());
    CHECK(h.stored(id).spec.oauth.client_auth == OAuthClientAuth::Form);
    CHECK(h.stored(id).revision == 1);
    CHECK(h.results("outbound.connection.update") == std::vector<std::string>{"denied"});

    // The credential sent again must itself suit basic.
    basic["credential"] = {{"user", "client+id/1"}, {"secret", "S3cret+/Value==&?"}};
    CHECK(h.call("PUT", path_of(id), basic.dump())->status == 400);
    CHECK(h.stored(id).spec.oauth.client_auth == OAuthClientAuth::Form);
    basic["credential"] = {{"user", "client-id.1"}, {"secret", "Secret.Value-1~"}};
    CHECK(h.call("PUT", path_of(id), basic.dump())->status == 200);
    CHECK(h.stored(id).spec.oauth.client_auth == OAuthClientAuth::Basic);

    // Moving to form needs no credential.
    auto back = oauth_replace_body(h.stored(id));
    back["oauth"]["client_auth"] = "form";
    CHECK(h.call("PUT", path_of(id), back.dump())->status == 200);
    CHECK(h.stored(id).spec.oauth.client_auth == OAuthClientAuth::Form);
}

TEST_CASE("outbound connection routes[pg]: an oauth body that does not fit its scheme is refused",
          "[pg][outbound_connection_routes][outbound_oauth]") {
    Harness h;
    h.start();
    const auto refused = [&](const json& body, const std::string& message = {}) {
        h.audit.clear();
        const auto res = h.call("POST", kBase, body.dump());
        INFO(body.dump() << " -> " << res->body);
        CHECK(res->status == 400);
        if (!message.empty())
            CHECK(message_of(*res) == message);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.count() == 0);
    };

    auto missing = oauth_create_body();
    missing.erase("oauth");
    refused(missing);
    auto other_scheme = create_body();
    other_scheme["oauth"] = oauth_create_body()["oauth"];
    refused(other_scheme);

    // Reserved characters in the client id or secret need the form style.
    auto reserved = oauth_create_body();
    reserved["credential"] = {{"user", "client-id-1"}, {"secret", "has&=+/%"}};
    refused(reserved, "credential is not valid for this auth_scheme");
    reserved["oauth"]["client_auth"] = "form";
    CHECK(h.call("POST", kBase, reserved.dump())->status == 201);
    h.audit.clear();

    // No client id, and no credential at all.
    auto no_user = oauth_create_body("second");
    no_user["credential"] = {{"secret", "client-secret-value"}};
    CHECK(h.call("POST", kBase, no_user.dump())->status == 400);
    auto no_cred = oauth_create_body("third");
    no_cred.erase("credential");
    CHECK(h.call("POST", kBase, no_cred.dump())->status == 400);

    // An extra field value that is the client secret.
    auto echo = oauth_create_body("fourth");
    echo["oauth"]["extra_fields"] =
        json::array({{{"name", "hint"}, {"value", "x-client-secret-value-y"}}});
    const auto echoed = h.call("POST", kBase, echo.dump());
    CHECK(echoed->status == 400);
    CHECK(message_of(*echoed) == "oauth settings are not valid for this auth_scheme");
    CHECK(echoed->body.find("client-secret-value") == std::string::npos);

    // Settings the connection rules refuse.
    auto bad_path = oauth_create_body("fifth");
    bad_path["oauth"]["token_path"] = "oauth/token";
    CHECK(h.call("POST", kBase, bad_path.dump())->status == 400);
    CHECK(h.count() == 1);
}

TEST_CASE("outbound connection routes[pg]: T-LEAK no client id or secret in a reply, row or log",
          "[pg][outbound_connection_routes][security][outbound_oauth]") {
    LogCapture logs;
    Harness h;
    h.start();
    // The form style takes reserved characters, the basic style unreserved ones only.
    const std::string form_id = "leak+client+id/1";
    const std::string form_secret = "Form+S3cret/value==&?%";
    const std::string basic_id = "leak-client.id~2";
    const std::string basic_secret = "Basic.S3cret-value~9";

    std::string replies;
    const auto send = [&](const std::string& method, const std::string& path,
                          const std::string& body = {}) {
        auto res = h.call(method, path, body);
        replies += res->body + "\n";
        for (const auto& [header, value] : res->headers)
            replies += header + ": " + value + "\n";
        return res;
    };
    const auto make = [&](const std::string& slug, const std::string& style, const std::string& id,
                          const std::string& secret) {
        auto body = oauth_create_body(slug);
        body["oauth"]["client_auth"] = style;
        body["credential"] = {{"user", id}, {"secret", secret}};
        const auto res = send("POST", kBase, body.dump());
        REQUIRE(res->status == 201);
        const auto cid = json::parse(res->body)["data"]["id"].get<std::int64_t>();
        // Errors after a credential was read: taken slug, a stale revision, an unknown key, a
        // moved token endpoint that is refused, and a credential that does not suit the style.
        CHECK(send("POST", kBase, body.dump())->status == 409);
        auto replace = oauth_replace_body(h.stored(cid));
        replace["credential"] = {{"user", id}, {"secret", secret}};
        replace["revision"] = 99;
        CHECK(send("PUT", path_of(cid), replace.dump())->status == 409);
        replace["revision"] = h.stored(cid).revision;
        CHECK(send("PUT", path_of(cid), replace.dump())->status == 200);
        replace["unknown"] = id;
        CHECK(send("PUT", path_of(cid), replace.dump())->status == 400);
        replace.erase("unknown");
        replace["revision"] = h.stored(cid).revision;
        replace["oauth"]["token_host"] = "10.0.0.9";
        CHECK(send("PUT", path_of(cid), replace.dump())->status == 400);
        replace["oauth"]["token_host"] = "auth.example.com";
        replace["oauth"]["client_auth"] = "basic";
        replace["credential"] = {{"user", id}, {"secret", secret + " tail"}};
        send("PUT", path_of(cid), replace.dump());
        send("GET", path_of(cid));
        send("POST", path_of(cid, "/pause"));
    };
    make("leak_form", "form", form_id, form_secret);
    make("leak_basic", "basic", basic_id, basic_secret);
    send("GET", kBase);

    std::string audit;
    for (const auto& row : h.audit)
        audit += row.line() + "\n";
    REQUIRE(replies.find("leak_form") != std::string::npos); // the scan reads replies
    REQUIRE(audit.find("leak_form") != std::string::npos);
    REQUIRE(logs.text().find("outbound_connection_store") != std::string::npos);

    std::vector<std::string> needles{form_id, form_secret, basic_id, basic_secret};
    for (std::size_t i = 0; i < 4; ++i) {
        const std::string raw = needles[i];
        needles.push_back(base64_of(raw));
        needles.push_back(url_encoded_of(raw));
        needles.push_back(hex_of(raw));
    }
    needles.push_back(base64_of(form_id + ":" + form_secret));
    needles.push_back(base64_of(basic_id + ":" + basic_secret));
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(replies.find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
    }
}

// ---------------------------------------------------------------------------------------------
// POST /api/v1/outbound/connections/{id}/credential/test
// ---------------------------------------------------------------------------------------------

namespace {

constexpr const char* kTestOp = "outbound.connection.credential.test";
constexpr const char* kLiveUser = "live-client-id";
constexpr const char* kLiveSecret = "Live-Secret_Value9";
constexpr const char* kStagedUser = "trial-client-id";
constexpr const char* kStagedSecret = "Staged-Secret_Value9";

/// The create body of an oauth connection whose token endpoint is on `port`.
json trial_create_body(std::string slug, int port, const std::string& client_auth = "basic") {
    auto body = oauth_create_body(std::move(slug));
    body["oauth"]["token_port"] = port;
    body["oauth"]["client_auth"] = client_auth;
    body["credential"] = {{"user", kLiveUser}, {"secret", kLiveSecret}};
    return body;
}

/// An oauth connection of the harness's token endpoint, with a credential staged unless `stage` is
/// false. Its numbers are then revision 1 and next_revision 1 (0 when nothing is staged).
std::int64_t trial_connection(Harness& h, const std::string& slug, bool stage = true,
                              const std::string& client_auth = "basic") {
    const auto id = h.create(trial_create_body(slug, h.token_port(), client_auth));
    if (stage) {
        const auto staged = h.call("POST", credential_path_of(id, "stage"),
                                   stage_body(h.stored(id), kStagedSecret, kStagedUser).dump());
        REQUIRE(staged->status == 200);
    }
    return id;
}

std::unique_ptr<httplib::Response> run_test(Harness& h, std::int64_t id) {
    return h.call("POST", credential_path_of(id, "test"), promote_body(h.stored(id)).dump());
}

json data_of(const httplib::Response& res) {
    return json::parse(res.body).at("data");
}

/// `error.retry_after_ms` of an A4 error reply, or -1 when it is null or absent.
std::int64_t retry_after_ms_of(const httplib::Response& res) {
    const auto error = json::parse(res.body).at("error");
    if (!error.contains("retry_after_ms") || !error.at("retry_after_ms").is_number_integer())
        return -1;
    return error.at("retry_after_ms").get<std::int64_t>();
}

/// The staged credential and both numbers are as they were: a test changes nothing stored.
void check_stored_as(Harness& h, std::int64_t id, const Connection& before) {
    const auto now = h.stored(id);
    CHECK(now.revision == before.revision);
    CHECK(now.next_revision == before.next_revision);
    CHECK(now.next_staged_at == before.next_staged_at);
    CHECK(now.paused == before.paused);
    CHECK(current_secret(h, id) == kLiveSecret);
}

fv::Script status_script(int status, std::string body = {}) {
    fv::Response r;
    r.status = status;
    r.body = std::move(body);
    return fv::Script::respond(std::move(r));
}

} // namespace

TEST_CASE("outbound connection routes[pg]: a credential test answers 200 with one result and one "
          "status class, whatever the token endpoint said",
          "[pg][outbound_connection_routes][outbound_trial]") {
    struct Case {
        fv::Script script;
        const char* result;
        const char* status_class;
    };
    std::vector<Case> cases;
    cases.push_back({fv::Script::token_response("vendor-token-1", 1799), "ok", "2xx"});
    cases.push_back({status_script(401), "refused", "4xx"});
    cases.push_back({status_script(400), "refused", "4xx"});
    cases.push_back({status_script(429), "unavailable", "4xx"});
    cases.push_back({status_script(408), "unavailable", "4xx"});
    cases.push_back({status_script(503), "unavailable", "5xx"});
    cases.push_back(
        {fv::Script::redirect(302, "https://elsewhere.example.com/x"), "invalid_response", "3xx"});
    cases.push_back({status_script(200, "this is not a token"), "invalid_response", "2xx"});
    cases.push_back({fv::Script::reset_after(fv::Read::Request), "unavailable", "none"});

    Harness h;
    std::int64_t first_id = 0;
    fv::ListenerOptions options;
    for (const auto& c : cases)
        options.scripts.push_back(c.script);
    h.use_vendor(std::move(options));
    h.start();

    for (std::size_t i = 0; i < cases.size(); ++i) {
        const auto& c = cases[i];
        INFO("case " << i << " " << c.result << " " << c.status_class);
        const auto id = trial_connection(h, "trial_" + std::to_string(i));
        // A paused connection is tested as well, and stays paused.
        if (i == 0) {
            first_id = id;
            REQUIRE(h.call("POST", path_of(id, "/pause"))->status == 200);
        }
        const auto before = h.stored(id);
        h.audit.clear();

        const auto res = run_test(h, id);
        INFO(res->body);
        REQUIRE(res->status == 200);
        CHECK(res->get_header_value("Cache-Control") == "no-store, private");
        CHECK_FALSE(res->get_header_value("Sec-Audit-Failed") == "true");
        // Exactly these five fields: no vendor text, no exact status, no token, nothing more.
        CHECK(data_of(*res) == json{{"id", id},
                                    {"revision", before.revision},
                                    {"next_revision", before.next_revision},
                                    {"result", c.result},
                                    {"status_class", c.status_class}});
        // One call, and nothing stored moved.
        CHECK(h.vendor->accepted() == i + 1);
        check_stored_as(h, id, before);

        const bool passed = std::string_view{c.result} == "ok";
        CHECK(h.results(kTestOp) ==
              std::vector<std::string>{"attempted", passed ? "success" : "failure"});
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[0].target_type == "OutboundConnection");
        CHECK(h.audit[0].target_id == std::to_string(id));
        CHECK(h.audit[0].detail.find("slug=trial_" + std::to_string(i)) != std::string::npos);
        CHECK(h.audit[0].detail.find("revision=1 next_revision=1") != std::string::npos);
        CHECK(h.audit[0].detail.find("test_result") == std::string::npos);
        CHECK(h.audit[1].detail.starts_with(h.audit[0].detail));
        CHECK(h.audit[1].detail.ends_with(std::string{" test_result="} + c.result +
                                          " status_class=" + c.status_class));
    }
    CHECK(h.stored(first_id).paused);

    // The staged credential, never the current one, went to the token endpoint.
    REQUIRE(h.vendor->wait_for_finished(1, std::chrono::seconds(5)));
    const auto first = h.vendor->connection(1);
    REQUIRE(first.has_value());
    CHECK(first->request_head.find(base64_of(std::string{kStagedUser} + ":" + kStagedSecret)) !=
          std::string::npos);
    CHECK(first->request_head.find(base64_of(std::string{kLiveUser} + ":" + kLiveSecret)) ==
          std::string::npos);
    CHECK(first->request_body.starts_with("grant_type=client_credentials"));
}

TEST_CASE("outbound connection routes[pg]: a credential test sends nothing to this server's own "
          "address or when its own addresses are unreadable",
          "[pg][outbound_connection_routes][outbound_trial][outbound_address_rules]") {
    OwnSet own;
    Harness h;
    h.rules = own.rules();
    fv::ListenerOptions options;
    options.scripts.push_back(fv::Script::token_response("vendor-token-1", 1799));
    h.use_vendor(std::move(options));
    h.start();
    const auto control = trial_connection(h, "own_control");
    const auto mine = trial_connection(h, "own_mine");
    const auto blind = trial_connection(h, "own_blind");
    const auto unreadable = [&](const httplib::Response& res) {
        INFO(res.body);
        REQUIRE(res.status == 200);
        CHECK(data_of(res).at("result") == "unavailable");
        CHECK(data_of(res).at("status_class") == "none");
    };

    // Not an own address: the call is made.
    own.addresses = {"192.0.2.1"};
    const auto ok = run_test(h, control);
    REQUIRE(ok->status == 200);
    CHECK(data_of(*ok).at("result") == "ok");
    CHECK(h.vendor->accepted() == 1);

    // The vendor's address is the server's own: nothing is sent.
    own.addresses = {"127.0.0.1"};
    unreadable(*run_test(h, mine));
    // The set cannot be read: nothing is sent.
    own.addresses = {"192.0.2.1"};
    own.unknown = true;
    unreadable(*run_test(h, blind));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    CHECK(h.vendor->accepted() == 1);
}

TEST_CASE("outbound connection routes[pg]: a credential test refused before the call sends "
          "nothing and says why",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto reply_is = [&](const httplib::Response& res, int status, std::string_view reason) {
        INFO(res.body);
        CHECK(res.status == status);
        CHECK(reason_of(res) == reason);
        CHECK(h.results(kTestOp) == std::vector<std::string>{"denied"});
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].detail.find("reason=" + std::string{reason}) != std::string::npos);
        CHECK(transport.calls == 0);
        h.audit.clear();
    };

    SECTION("a body that is not exactly the two numbers") {
        const auto id = trial_connection(h, "bad_body");
        h.audit.clear();
        for (const std::string& body :
             {std::string{}, std::string{"not json"}, std::string{R"({"revision":1})"},
              std::string{R"({"next_revision":1})"},
              std::string{
                  R"({"revision":1,"next_revision":1,"credential":{"secret":"zzz-marker"}})"},
              std::string{R"({"revision":0,"next_revision":1})"},
              std::string{R"({"revision":1,"next_revision":-1})"},
              std::string{R"({"revision":"1","next_revision":1})"}}) {
            INFO(body);
            const auto res = h.call("POST", credential_path_of(id, "test"), body);
            CHECK(res->body.find("zzz-marker") == std::string::npos);
            reply_is(*res, 400, "bad_body");
        }
        // Over the cap: refused before it is read, with no row.
        const auto huge = h.call("POST", credential_path_of(id, "test"),
                                 std::string(kConnectionBodyMaxBytes + 1, 'a'));
        CHECK(huge->status == 413);
        CHECK(reason_of(*huge) == "body_too_large");
        CHECK(h.audit.empty());
    }

    SECTION("an unknown or oversized id") {
        for (const std::string bad : {"999999", "99999999999999999999999999"}) {
            INFO(bad);
            const auto res = h.call("POST", std::string{kBase} + "/" + bad + "/credential/test",
                                    R"({"revision":1,"next_revision":0})");
            reply_is(*res, 404, "not_found");
        }
        // The body is read before the connection: a bad body for an id that does not exist is
        // answered as a bad body.
        const auto bad = h.call("POST", std::string{kBase} + "/999999/credential/test", "not json");
        reply_is(*bad, 400, "bad_body");
    }

    SECTION("a scheme with no token endpoint, each of the other four") {
        for (const std::string scheme : {"none", "basic", "bearer_static", "api_key_header"}) {
            INFO(scheme);
            auto body = create_body("scheme_" + scheme);
            body["auth_scheme"] = scheme;
            if (scheme == "none")
                body.erase("credential");
            if (scheme == "basic")
                body["credential"] = {{"user", "svc-user"}, {"secret", "svc-secret-1"}};
            if (scheme == "api_key_header")
                body["api_key_header"] = "X-Service-Key";
            const auto id = h.create(body);
            h.audit.clear();
            const auto res = run_test(h, id);
            reply_is(*res, 409, "test_not_supported");
            // The scheme is judged before the numbers: with stale numbers the answer is the same.
            const auto stale = h.call("POST", credential_path_of(id, "test"),
                                      R"({"revision":9,"next_revision":9})");
            reply_is(*stale, 409, "test_not_supported");
        }
    }

    SECTION("stale numbers, then nothing staged") {
        const auto id = trial_connection(h, "numbers", /*stage=*/false);
        h.audit.clear();
        // Nothing is staged: the numbers are judged first, so a stale one is `changed`.
        const auto stale_revision =
            h.call("POST", credential_path_of(id, "test"), R"({"revision":2,"next_revision":0})");
        reply_is(*stale_revision, 409, "changed");
        const auto stale_next =
            h.call("POST", credential_path_of(id, "test"), R"({"revision":1,"next_revision":3})");
        reply_is(*stale_next, 409, "changed");
        const auto missing = run_test(h, id);
        reply_is(*missing, 409, "next_missing");
        CHECK(h.stored(id).next_revision == 0);

        // Staged, then stale: still `changed`, and the right numbers are accepted.
        REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                       stage_body(h.stored(id), kStagedSecret, kStagedUser).dump())
                    ->status == 200);
        h.audit.clear();
        const auto old_numbers =
            h.call("POST", credential_path_of(id, "test"), R"({"revision":1,"next_revision":0})");
        reply_is(*old_numbers, 409, "changed");
        CHECK(run_test(h, id)->status == 200);
        CHECK(transport.calls == 1);
    }

    SECTION("a staged value that does not open, and the minute is not used up") {
        const auto id = trial_connection(h, "unusable");
        pg::PgConn conn{PQconnectdb(h.pg.db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult flipped{
            PQexec(conn.get(), "UPDATE outbound_connection_store.connection SET next_credential = "
                               "set_byte(next_credential, length(next_credential) - 1, "
                               "get_byte(next_credential, length(next_credential) - 1) # 255)")};
        REQUIRE(flipped.ok());
        h.audit.clear();
        const auto res = run_test(h, id);
        INFO(res->body);
        CHECK(res->status == 409);
        CHECK(reason_of(*res) == "next_unusable");
        CHECK(message_of(*res) == "the staged credential cannot be used; stage it again");
        CHECK(h.results(kTestOp) == std::vector<std::string>{"attempted", "failure"});
        CHECK(transport.calls == 0);
        // No call was made, so the same connection is tested again at once once it is staged anew.
        REQUIRE(h.call("POST", credential_path_of(id, "discard"), discard_body(h.stored(id)).dump())
                    ->status == 200);
        REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                       stage_body(h.stored(id), kStagedSecret, kStagedUser).dump())
                    ->status == 200);
        CHECK(run_test(h, id)->status == 200);
        CHECK(transport.calls == 1);
    }
}

TEST_CASE("outbound connection routes[pg]: a credential test is limited per connection and in the "
          "server, with the denial's own retry time",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto retry_header = [](const httplib::Response& res) {
        return res.get_header_value("Retry-After");
    };

    SECTION("one call per connection per minute, counted from the start of the call") {
        const auto id = trial_connection(h, "limited");
        REQUIRE(run_test(h, id)->status == 200);
        CHECK(transport.calls == 1);
        h.audit.clear();

        const auto soon = run_test(h, id);
        INFO(soon->body);
        CHECK(soon->status == 429);
        CHECK(reason_of(*soon) == "test_too_soon");
        CHECK(retry_header(*soon) == "60");
        CHECK(retry_after_ms_of(*soon) == 60000);
        CHECK(h.results(kTestOp) == std::vector<std::string>{"denied"});
        CHECK(transport.calls == 1);

        h.trial_ms = 30000;
        const auto half = run_test(h, id);
        CHECK(half->status == 429);
        CHECK(retry_header(*half) == "30");
        CHECK(retry_after_ms_of(*half) == 30000);

        // One millisecond short of the minute: the time left is rounded up to a whole second in the
        // header and exact in the body.
        h.trial_ms = 59999;
        const auto edge = run_test(h, id);
        CHECK(edge->status == 429);
        CHECK(retry_header(*edge) == "1");
        CHECK(retry_after_ms_of(*edge) == 1);
        CHECK(transport.calls == 1);

        h.trial_ms = 60000;
        CHECK(run_test(h, id)->status == 200);
        CHECK(transport.calls == 2);
        // The new minute counts from this call, not from the first.
        h.trial_ms = 60001;
        const auto again = run_test(h, id);
        CHECK(again->status == 429);
        CHECK(retry_after_ms_of(*again) == 59999);
        CHECK(retry_header(*again) == "60");

        // Another connection has its own minute.
        const auto other = trial_connection(h, "limited_two");
        CHECK(run_test(h, other)->status == 200);
    }

    SECTION("two at once in the server, a third refused, a running one refused for the same "
            "connection") {
        transport.hold = true;
        const auto a = trial_connection(h, "busy_a");
        const auto b = trial_connection(h, "busy_b");
        const auto c = trial_connection(h, "busy_c");
        std::unique_ptr<httplib::Response> reply_a;
        std::unique_ptr<httplib::Response> reply_b;
        {
            const auto body_a = promote_body(h.stored(a)).dump();
            const auto body_b = promote_body(h.stored(b)).dump();
            std::jthread thread_a{[&] {
                reply_a = h.sink.dispatch("POST", credential_path_of(a, "test"), body_a);
            }};
            std::jthread thread_b{[&] {
                reply_b = h.sink.dispatch("POST", credential_path_of(b, "test"), body_b);
            }};
            // Declared after the threads, so it opens the hold before they are joined.
            const ReleaseOnExit release{transport};
            REQUIRE(transport.wait_entered(2));
            h.audit.clear();

            const auto busy = run_test(h, c);
            INFO(busy->body);
            CHECK(busy->status == 503);
            CHECK(reason_of(*busy) == "test_busy");
            CHECK(retry_header(*busy) == "10");
            CHECK(retry_after_ms_of(*busy) == 10000);
            // The server's own limit is not a fault of the caller.
            CHECK(h.results(kTestOp) == std::vector<std::string>{"failure"});

            h.audit.clear();
            const auto running = run_test(h, a);
            CHECK(running->status == 429);
            CHECK(reason_of(*running) == "test_too_soon");
            // Its call has started: the hint is the time left of the minute, not the busy time.
            CHECK(retry_header(*running) == "60");
            CHECK(retry_after_ms_of(*running) == 60000);
            CHECK(h.results(kTestOp) == std::vector<std::string>{"denied"});
            CHECK(transport.calls == 2);
            h.trial_ms = 20000;
            const auto later = run_test(h, a);
            CHECK(later->status == 429);
            CHECK(retry_header(*later) == "40");
            CHECK(retry_after_ms_of(*later) == 40000);

            transport.release();
        }
        REQUIRE(reply_a);
        REQUIRE(reply_b);
        CHECK(reply_a->status == 200);
        CHECK(reply_b->status == 200);
        CHECK_FALSE(transport.timed_out);
        // The places are back, and the refused one never used its minute.
        CHECK(run_test(h, c)->status == 200);
        // The two that ran have used theirs.
        CHECK(run_test(h, a)->status == 429);
    }

    SECTION("a test after the server began to stop is refused and sends nothing") {
        const auto id = trial_connection(h, "stopping");
        h.trial_stopping = true;
        h.audit.clear();
        const auto res = run_test(h, id);
        CHECK(res->status == 503);
        CHECK(reason_of(*res) == "store_unavailable");
        CHECK(transport.calls == 0);
    }
}

TEST_CASE("outbound connection routes[pg]: a credential test without its attempted row makes no "
          "call and keeps the place",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto id = trial_connection(h, "no_row");
    const auto before = h.stored(id);
    h.audit_fails = {"attempted"};
    const auto res = run_test(h, id);
    CHECK(res->status == 503);
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(transport.calls == 0);
    check_stored_as(h, id, before);
    // The attempted row failed before the call: the minute is not used and the place is back.
    h.audit_fails.clear();
    CHECK(run_test(h, id)->status == 200);
    CHECK(transport.calls == 1);
}

TEST_CASE("outbound connection routes[pg]: a lost outcome row of a credential test keeps the 200 "
          "and says so",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto lost = [](const httplib::Response& res, std::string_view result) {
        INFO(res.body);
        CHECK(res.status == 200);
        CHECK(res.get_header_value("Sec-Audit-Failed") == "true");
        CHECK(data_of(res).at("audit_persisted") == false);
        CHECK(data_of(res).at("result") == result);
    };
    SECTION("a pass") {
        const auto id = trial_connection(h, "lost_ok");
        h.audit_fails = {"success"};
        lost(*run_test(h, id), "ok");
    }
    SECTION("a test that did not pass") {
        transport.handler = [](const PreparedRequest&) {
            return scripted_answer(401);
        };
        const auto id = trial_connection(h, "lost_refused");
        h.audit_fails = {"failure"};
        lost(*run_test(h, id), "refused");
    }
}

TEST_CASE("outbound connection routes[pg]: a credential test that throws gives a fixed 503 and a "
          "failure row",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    std::atomic<bool> fail{true};
    transport.handler = [&fail](const PreparedRequest&) -> SendResult {
        if (fail)
            throw std::runtime_error("boom-marker");
        return scripted_answer(200, token_body("scripted-token-2"));
    };
    LogCapture logs;
    h.start();
    const auto id = trial_connection(h, "throws");
    h.audit.clear();
    const auto res = run_test(h, id);
    INFO(res->body);
    CHECK(res->status == 503);
    CHECK(reason_of(*res) == "test_failed");
    CHECK(message_of(*res) == "the credential test could not be completed");
    CHECK(res->body.find("boom-marker") == std::string::npos);
    CHECK(h.results(kTestOp) == std::vector<std::string>{"attempted", "failure"});
    CHECK(h.audit.back().detail.find("reason=test_failed") != std::string::npos);
    CHECK(h.audit.back().detail.find("boom-marker") == std::string::npos);
    CHECK(logs.text().find("boom-marker") == std::string::npos);
    // One warning line, with the connection id and fixed words only.
    const std::string line =
        "the credential test of connection " + std::to_string(id) + " ended in a fault";
    const auto first_at = logs.text().find(line);
    REQUIRE(first_at != std::string::npos);
    CHECK(logs.text().find(line, first_at + 1) == std::string::npos);
    // The call may have been made, so the answer says to wait the whole minute.
    CHECK(retry_after_ms_of(*res) == 60000);
    CHECK(res->get_header_value("Retry-After") == "60");
    // The call was made, so the minute is used; the place is back, so another connection runs.
    CHECK(run_test(h, id)->status == 429);
    fail = false;
    const auto other = trial_connection(h, "throws_two");
    CHECK(run_test(h, other)->status == 200);
}

TEST_CASE("outbound connection routes[pg]: a credential test that throws with its failure row "
          "lost still answers 503 test_failed and says so",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    transport.handler = [](const PreparedRequest&) -> SendResult {
        throw std::runtime_error("boom-marker");
    };
    h.start();
    const auto id = trial_connection(h, "throws_lost");
    h.audit.clear();
    h.audit_fails = {"failure"};
    const auto res = run_test(h, id);
    INFO(res->body);
    CHECK(res->status == 503);
    CHECK(reason_of(*res) == "test_failed");
    CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    CHECK(res->get_header_value("Retry-After") == "60");
    CHECK(res->body.find("boom-marker") == std::string::npos);
    // Only the attempted row is stored.
    CHECK(h.results(kTestOp) == std::vector<std::string>{"attempted"});
}

TEST_CASE("outbound connection routes[pg]: a trial that is not wired answers 503 before any gate",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    h.wire_trial = false;
    h.start();
    const auto id = h.create(create_body());
    h.audit.clear();
    h.perm_calls.clear();
    h.step_up_labels.clear();
    const auto res =
        h.call("POST", credential_path_of(id, "test"), R"({"revision":1,"next_revision":0})");
    CHECK(res->status == 503);
    CHECK(h.audit.empty());
    CHECK(h.perm_calls.empty());
    CHECK(h.step_up_labels.empty());
    // The other credential routes do not need it.
    CHECK(h.call("POST", credential_path_of(id, "discard"), R"({"next_revision":0})")->status ==
          409);
}

TEST_CASE("outbound connection routes[pg]: the store is asked before the body is read",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    h.wire_store = false;
    h.start();
    h.audit.clear();
    // A bad body and a good one get the same 503, and neither writes a row.
    CHECK(h.call("POST", credential_path_of(1, "test"), "{}")->status == 503);
    CHECK(h.call("POST", credential_path_of(1, "test"), R"({"revision":1,"next_revision":0})")
              ->status == 503);
    CHECK(h.audit.empty());
}

TEST_CASE("outbound connection routes[pg]: an error of the trial after the attempted row answers "
          "as a promote does and keeps the minute",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto id = trial_connection(h, "late_error");
    // Each case fails the open of the staged credential, once, after the attempted row.
    const auto fails = [&](std::function<std::optional<ConnectionError>()> hook, int status,
                           std::string_view reason, std::string_view audit_result) {
        INFO(reason);
        h.before_open = std::move(hook);
        h.audit.clear();
        const auto res = run_test(h, id);
        INFO(res->body);
        CHECK(res->status == status);
        CHECK(reason_of(*res) == reason);
        CHECK(h.results(kTestOp) ==
              std::vector<std::string>{"attempted", std::string{audit_result}});
        CHECK(h.audit.back().detail.find("reason=" + std::string{reason}) != std::string::npos);
        CHECK(transport.calls == 0);
        // No call was made, so the minute is not used: once a credential is staged, the same
        // connection runs at once.
        if (!h.stored(id).next_staged_at)
            REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                           stage_body(h.stored(id), kStagedSecret, kStagedUser).dump())
                        ->status == 200);
        h.audit.clear();
        const auto again = run_test(h, id);
        CHECK(again->status == 200);
    };

    SECTION("another call staged again between the row and the open") {
        fails(
            [&]() -> std::optional<ConnectionError> {
                REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                               stage_body(h.stored(id), "Newer-Secret_Value9", kStagedUser).dump())
                            ->status == 200);
                return std::nullopt;
            },
            409, "changed", "denied");
        CHECK(transport.calls == 1);
    }
    SECTION("another call discarded it between the row and the open") {
        fails(
            [&]() -> std::optional<ConnectionError> {
                REQUIRE(h.call("POST", credential_path_of(id, "discard"),
                               discard_body(h.stored(id)).dump())
                            ->status == 200);
                return std::nullopt;
            },
            // The discard moved next_revision, and the open compares both numbers with the row
            // before it asks whether anything is staged: the body's numbers are stale, so
            // `changed`.
            409, "changed", "denied");
        CHECK(transport.calls == 1);
    }
    SECTION("the staged credential was gone when it was opened") {
        // Not reachable through the routes, which compare the numbers first; the hook gives the
        // open's answer directly.
        fails([]() -> std::optional<ConnectionError> { return ConnectionError::NextMissing; }, 409,
              "next_missing", "denied");
        CHECK(transport.calls == 1);
    }
    SECTION("the store failed") {
        fails([]() -> std::optional<ConnectionError> { return ConnectionError::DbError; }, 503,
              "db_error", "failure");
        CHECK(transport.calls == 1);
    }
    SECTION("the store is unavailable") {
        fails([]() -> std::optional<ConnectionError> { return ConnectionError::StoreUnavailable; },
              503, "store_unavailable", "failure");
        CHECK(transport.calls == 1);
    }
}

TEST_CASE("outbound connection routes[pg]: a promote needs no test and follows a refused or "
          "unavailable one",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    h.start();
    const auto promote_after = [&](int vendor_status, std::string_view slug,
                                   std::string_view result) {
        INFO(slug);
        transport.handler = [vendor_status](const PreparedRequest&) {
            return scripted_answer(vendor_status);
        };
        const auto id = trial_connection(h, std::string{slug});
        const auto res = run_test(h, id);
        REQUIRE(res->status == 200);
        CHECK(data_of(*res).at("result") == result);
        const auto promoted =
            h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump());
        INFO(promoted->body);
        CHECK(promoted->status == 200);
        CHECK(current_secret(h, id) == kStagedSecret);
    };
    promote_after(401, "after_refused", "refused");
    promote_after(503, "after_unavailable", "unavailable");

    const auto id = trial_connection(h, "no_test");
    CHECK(h.call("POST", credential_path_of(id, "promote"), promote_body(h.stored(id)).dump())
              ->status == 200);
    CHECK(current_secret(h, id) == kStagedSecret);
}

TEST_CASE("outbound connection routes[pg]: a stage, promote or discard during a credential test "
          "waits for nothing and the reply keeps the tested numbers",
          "[pg][outbound_connection_routes][outbound_trial]") {
    Harness h;
    auto& transport = h.use_scripted();
    transport.hold = true;
    h.start();
    const auto id = trial_connection(h, "race");
    const auto tested = h.stored(id);
    std::unique_ptr<httplib::Response> reply;
    const auto body = promote_body(tested).dump();
    {
        std::jthread runner{[&] {
            reply = h.sink.dispatch("POST", credential_path_of(id, "test"), body);
        }};
        const ReleaseOnExit release{transport}; // opens the hold before the thread is joined
        REQUIRE(transport.wait_entered(1));

        SECTION("stage") {
            const auto res =
                h.call("POST", credential_path_of(id, "stage"),
                       stage_body(h.stored(id), "Newer-Secret_Value9", kStagedUser).dump());
            CHECK(res->status == 200);
        }
        SECTION("promote") {
            const auto res = h.call("POST", credential_path_of(id, "promote"),
                                    promote_body(h.stored(id)).dump());
            CHECK(res->status == 200);
        }
        SECTION("discard") {
            const auto res = h.call("POST", credential_path_of(id, "discard"),
                                    discard_body(h.stored(id)).dump());
            CHECK(res->status == 200);
        }
        // The competing call was answered while the test still held its call.
        CHECK_FALSE(transport.timed_out);
        transport.release();
    }
    REQUIRE(reply);
    INFO(reply->body);
    CHECK(reply->status == 200);
    CHECK_FALSE(transport.timed_out);
    // The result belongs to the numbers that were tested.
    CHECK(data_of(*reply) == json{{"id", id},
                                  {"revision", tested.revision},
                                  {"next_revision", tested.next_revision},
                                  {"result", "ok"},
                                  {"status_class", "2xx"}});
    // And a promote with those numbers is refused: the connection has moved on.
    const auto late = h.call("POST", credential_path_of(id, "promote"), body);
    CHECK(late->status == 409);
    CHECK(reason_of(*late) == "changed");
}

TEST_CASE("outbound connection routes[pg]: T-LEAK no client id, secret or token in a credential "
          "test reply, row or log",
          "[pg][outbound_connection_routes][security][outbound_trial]") {
    LogCapture logs;
    Harness h;
    const std::string token = "Leak-Token_Value-77";
    const auto pair_text = [](std::string_view user, std::string_view secret) {
        return std::string{user} + ":" + std::string{secret};
    };
    // The token endpoint echoes every form of every value it could have seen.
    std::string echo;
    for (const std::string& value : {std::string{kStagedUser}, std::string{kStagedSecret},
                                     std::string{kLiveUser}, std::string{kLiveSecret}, token}) {
        echo += " " + value + " " + base64_of(value) + " " + url_encoded_of(value) + " " +
                hex_of(value);
    }
    echo += " " + base64_of(pair_text(kStagedUser, kStagedSecret)) + " " +
            base64_of(pair_text(kLiveUser, kLiveSecret));
    fv::ListenerOptions options;
    options.scripts.push_back(fv::Script::token_response(token, 1799, R"("scope":"echo")"));
    options.scripts.push_back(status_script(401, echo));
    options.scripts.push_back(status_script(200, "not json " + echo));
    options.scripts.push_back(status_script(503, echo));
    h.use_vendor(std::move(options));
    h.start();

    std::string replies;
    for (int i = 0; i < 4; ++i) {
        const auto id = trial_connection(h, "leak_trial_" + std::to_string(i));
        const auto res = run_test(h, id);
        REQUIRE(res->status == 200);
        replies += res->body + "\n";
        for (const auto& [name, value] : res->headers)
            replies += name + ": " + value + "\n";
    }
    std::string audit;
    for (const auto& row : h.audit)
        audit += row.line() + "\n";
    REQUIRE(replies.find("leak_trial_0") == std::string::npos); // the slug is in no reply
    REQUIRE(audit.find("leak_trial_0") != std::string::npos);   // the scan reads the rows
    REQUIRE(audit.find(kTestOp) != std::string::npos);
    REQUIRE(h.vendor->accepted() == 4);

    std::vector<std::string> needles;
    for (const std::string& value : {std::string{kStagedUser}, std::string{kStagedSecret},
                                     std::string{kLiveUser}, std::string{kLiveSecret}, token}) {
        needles.push_back(value);
        needles.push_back(base64_of(value));
        needles.push_back(url_encoded_of(value));
        needles.push_back(hex_of(value));
    }
    needles.push_back(base64_of(pair_text(kStagedUser, kStagedSecret)));
    needles.push_back(base64_of(pair_text(kLiveUser, kLiveSecret)));
    for (const auto& needle : needles) {
        INFO("needle " << needle);
        CHECK(replies.find(needle) == std::string::npos);
        CHECK(audit.find(needle) == std::string::npos);
        CHECK(logs.text().find(needle) == std::string::npos);
    }
}

TEST_CASE("outbound connection routes[pg]: a delete says the credential was removed, and a "
          "connection with none says none",
          "[pg][outbound_connection_routes]") {
    Harness h;
    h.start();
    const auto word_of = [](const AuditRow& row) {
        const auto at = row.detail.find(" credential=");
        REQUIRE(at != std::string::npos);
        const auto start = at + std::string_view{" credential="}.size();
        return row.detail.substr(start, row.detail.find(' ', start) - start);
    };
    const auto id = h.create(create_body());
    h.audit.clear();
    REQUIRE(h.call("DELETE", path_of(id))->status == 200);
    REQUIRE(h.results("outbound.connection.delete") ==
            std::vector<std::string>{"attempted", "success"});
    for (const auto& row : h.audit)
        CHECK(word_of(row) == "removed");

    auto none = create_body("plain");
    none["auth_scheme"] = "none";
    none.erase("credential");
    const auto none_id = h.create(none);
    h.audit.clear();
    REQUIRE(h.call("DELETE", path_of(none_id))->status == 200);
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit)
        CHECK(word_of(row) == "none");

    // The other writes keep their words: a pause and a resume leave the credential in place.
    const auto kept_id = h.create(create_body("kept"));
    h.audit.clear();
    REQUIRE(h.call("POST", path_of(kept_id, "/pause"))->status == 200);
    REQUIRE(h.call("POST", path_of(kept_id, "/resume"))->status == 200);
    REQUIRE(h.audit.size() == 4);
    for (const auto& row : h.audit)
        CHECK(word_of(row) == "kept");
}

// ---- TLS trust settings ----
namespace {

constexpr const char* kTlsPinA = "1wIqvuIJSf7rsW1LTfLX8jbTLE4WASkBMsehAfuGBT4=";
constexpr const char* kTlsPinB = "5mw8kLRA7ehzkxJDEeJV/byMn6iHelQagW8vPOv4BRU=";
constexpr const char* kTlsPinC = "VWAycU+jea+q4DO/u7nA7CwXT14PBJ3P2d/47euGAYk=";

/// The `tls` object of a body: the test authority, two pins and the floor `min_version`.
json tls_object(const char* min_version = "1.3") {
    json tls = json::object();
    tls["ca_pem"] = fv::shared_test_pki().ca_pem;
    tls["spki_pins"] = json::array({kTlsPinB, kTlsPinA});
    tls["min_version"] = min_version;
    return tls;
}

/// The `tls` object that repeats the settings of the stored connection `c`.
json tls_of(const Connection& c) {
    REQUIRE(c.spec.tls.has_value());
    json tls = json::object();
    tls["ca_pem"] = c.spec.tls->ca_pem;
    tls["spki_pins"] = c.spec.tls->spki_pins;
    tls["min_version"] = std::string{name(c.spec.tls->min_version)};
    if (c.spec.tls->has_client_certificate()) {
        tls["client_cert_pem"] = c.spec.tls->client_cert_pem;
        tls["client_key"] = c.spec.tls->client_key;
    }
    return tls;
}

/// A create body with TLS settings.
json tls_create_body(std::string slug = "pinned") {
    auto body = create_body(std::move(slug));
    body["tls"] = tls_object();
    return body;
}

/// The replace body that repeats `c` with its TLS settings, without a credential.
json tls_replace_body(const Connection& c) {
    auto body = replace_body(c);
    body["tls"] = tls_of(c);
    return body;
}

/// The words of an audit detail after `key`, up to the next space.
std::string words_after(const std::string& detail, std::string_view key) {
    const auto at = detail.find(key);
    REQUIRE(at != std::string::npos);
    const auto start = at + key.size();
    return detail.substr(start, detail.find(' ', start) - start);
}

} // namespace

TEST_CASE("outbound connection routes[pg]: tls settings are written, read and audited",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();

    // A connection without settings reads as null and audits `tls=none`.
    const auto plain = h.create(create_body("plain"));
    CHECK(json::parse(h.get("/" + std::to_string(plain))->body)["data"]["tls"].is_null());
    CHECK_FALSE(h.stored(plain).spec.tls.has_value());
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit)
        CHECK(row.detail.find(" tls=none ") != std::string::npos);

    h.audit.clear();
    const auto made = h.call("POST", kBase, tls_create_body().dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    const auto data = json::parse(made->body)["data"];
    const auto id = data.at("id").get<std::int64_t>();

    // What is stored and returned is the canonical form: the pins sorted, the bundle re-encoded.
    const auto canonical = canonical_ca_bundle(fv::shared_test_pki().ca_pem);
    REQUIRE(canonical.has_value());
    const auto stored = h.stored(id).spec.tls;
    REQUIRE(stored.has_value());
    CHECK(stored->ca_pem == *canonical);
    CHECK(stored->spki_pins == std::vector<std::string>{kTlsPinA, kTlsPinB});
    CHECK(stored->min_version == TlsFloor::Tls13);
    const auto& view = data.at("tls");
    REQUIRE(view.is_object());
    CHECK(view.at("ca_pem") == *canonical);
    CHECK(view.at("spki_pins") == json::array({kTlsPinA, kTlsPinB}));
    CHECK(view.at("min_version") == "1.3");
    const auto certificates = describe_ca_bundle(*canonical);
    REQUIRE(certificates.size() == 1);
    REQUIRE(view.at("ca_certificates").size() == 1);
    CHECK(view.at("ca_certificates")[0].at("sha256") == certificates[0].sha256);
    CHECK(view.at("ca_certificates")[0].at("not_after") == certificates[0].not_after);

    // A read and the list show the same.
    CHECK(json::parse(h.get("/" + std::to_string(id))->body)["data"] == data);
    bool listed = false;
    for (const auto& connection : json::parse(h.get()->body)["data"]["connections"])
        listed = listed || connection == data;
    CHECK(listed);

    // Both rows name counts, the floor and the start of the digest; neither holds a certificate
    // or a pin.
    REQUIRE(h.audit.size() == 2);
    const auto digest = tls_trust_digest(*stored);
    REQUIRE(digest.has_value());
    for (const auto& row : h.audit) {
        CHECK(row.detail.find(" tls=ca:1,pins:2,min:1.3,trust:" + digest->substr(0, 16) + " ") !=
              std::string::npos);
        CHECK(row.detail.find("tls_before") == std::string::npos);
        CHECK(row.detail.find("BEGIN") == std::string::npos);
        for (const auto* pin : {kTlsPinA, kTlsPinB, kTlsPinC})
            CHECK(row.detail.find(pin) == std::string::npos);
    }

    // `tls: null` on a create is the same as leaving it out.
    auto null_body = create_body("nulled");
    null_body["tls"] = nullptr;
    const auto nulled = h.create(null_body);
    CHECK_FALSE(h.stored(nulled).spec.tls.has_value());
}

TEST_CASE("outbound connection routes[pg]: a replace must say what becomes of the tls settings",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();
    const auto id = h.create(tls_create_body());
    const auto before = h.stored(id);
    h.audit.clear();

    // Left out: 409 tls_required, one denied row, no attempted row, nothing changed.
    const auto left_out = h.call("PUT", path_of(id), replace_body(before).dump());
    INFO(left_out->body);
    CHECK(left_out->status == 409);
    CHECK(reason_of(*left_out) == "tls_required");
    CHECK(message_of(*left_out).find("TLS settings") != std::string::npos);
    CHECK(json::parse(left_out->body)["error"]["remediation"].get<std::string>().find("null") !=
          std::string::npos);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].action == "outbound.connection.update");
    CHECK(h.audit[0].result == "denied");
    CHECK(h.audit[0].detail.find("reason=tls_required") != std::string::npos);
    CHECK(h.stored(id).spec == before.spec);
    CHECK(h.stored(id).revision == before.revision);

    // It is decided before the attempted row: a store that cannot write that row still answers 409.
    h.audit.clear();
    h.audit_fails = {"attempted"};
    const auto no_row = h.call("PUT", path_of(id), replace_body(before).dump());
    CHECK(no_row->status == 409);
    CHECK(reason_of(*no_row) == "tls_required");
    h.audit_fails.clear();

    // A replace that leaves out the settings and names a revision other than the one just read is
    // `changed`, whether it is far off or one ahead. The route answers it: one denied row, no
    // attempted row, nothing written.
    for (const auto ahead : {std::int64_t{5}, std::int64_t{1}}) {
        INFO("revision ahead by " << ahead);
        auto stale = replace_body(before);
        stale["revision"] = before.revision + ahead;
        h.audit.clear();
        h.audit_fails = {"attempted"};
        const auto stale_res = h.call("PUT", path_of(id), stale.dump());
        CHECK(stale_res->status == 409);
        CHECK(reason_of(*stale_res) == "changed");
        h.audit_fails.clear();
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.audit[0].detail.find("reason=changed") != std::string::npos);
        CHECK(h.stored(id).spec == before.spec);
        CHECK(h.stored(id).revision == before.revision);
    }
    {
        // A connection with no settings gets the same answer, so a racing replace that adds
        // settings cannot make the stated number come true.
        const auto bare = h.create(create_body("bare_stale"));
        auto stale = replace_body(h.stored(bare));
        stale["revision"] = h.stored(bare).revision + 1;
        h.audit.clear();
        h.audit_fails = {"attempted"};
        const auto res = h.call("PUT", path_of(bare), stale.dump());
        CHECK(res->status == 409);
        CHECK(reason_of(*res) == "changed");
        h.audit_fails.clear();
        CHECK(h.stored(bare).revision == 1);
    }
    {
        // Stating the settings, or null, is not touched: the store judges the revision, after the
        // attempted row.
        for (const bool null_tls : {false, true}) {
            auto stale = tls_replace_body(before);
            if (null_tls)
                stale["tls"] = nullptr;
            stale["revision"] = before.revision + 5;
            stale["credential"] = {{"secret", "tok-new-654321"}};
            h.audit.clear();
            const auto stated = h.call("PUT", path_of(id), stale.dump());
            CHECK(stated->status == 409);
            CHECK(reason_of(*stated) == "changed");
            CHECK(h.results("outbound.connection.update") ==
                  std::vector<std::string>{"attempted", "denied"});
        }
    }

    // Stated, the same settings are kept and the revision moves.
    h.audit.clear();
    const auto kept = h.call("PUT", path_of(id), tls_replace_body(before).dump());
    INFO(kept->body);
    REQUIRE(kept->status == 200);
    CHECK(h.stored(id).spec.tls == before.spec.tls);
    CHECK(json::parse(kept->body)["data"]["revision"] == before.revision + 1);
    for (const auto& row : h.audit)
        CHECK(row.detail.find("tls_before") == std::string::npos);

    // A connection that has none needs nothing said.
    const auto bare = h.create(create_body("bare"));
    const auto bare_put = h.call("PUT", path_of(bare), replace_body(h.stored(bare)).dump());
    CHECK(bare_put->status == 200);
}

TEST_CASE("outbound connection routes[pg]: the tls object as read is refused until its read-only "
          "members are left out",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();
    const auto id = h.create(tls_create_body());
    const auto before = h.stored(id);
    const auto read = json::parse(h.get("/" + std::to_string(id))->body)["data"]["tls"];
    REQUIRE(read.is_object());
    REQUIRE(read.contains("ca_certificates"));
    REQUIRE(read.contains("client_certificate"));

    // Sent back exactly as read, and with one of the two read-only members left out: each of them
    // is refused as an unknown key, one denied row, nothing written.
    auto echoed = replace_body(before);
    echoed["tls"] = read;
    for (const char* left_out : {"", "ca_certificates", "client_certificate"}) {
        CAPTURE(left_out);
        auto body = echoed;
        body["tls"].erase(left_out);
        h.audit.clear();
        const auto refused = h.call("PUT", path_of(id), body.dump());
        INFO(refused->body);
        CHECK(refused->status == 400);
        CHECK(reason_of(*refused) == "bad_body");
        CHECK(message_of(*refused).find("min_version, client_cert_pem and client_key") !=
              std::string::npos);
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
        CHECK(h.stored(id).revision == before.revision);
    }

    // The same object without either is accepted and keeps the settings.
    auto accepted = echoed;
    accepted["tls"].erase("ca_certificates");
    accepted["tls"].erase("client_certificate");
    const auto done = h.call("PUT", path_of(id), accepted.dump());
    INFO(done->body);
    REQUIRE(done->status == 200);
    CHECK(h.stored(id).spec.tls == before.spec.tls);
}

TEST_CASE("outbound connection routes[pg]: tls null removes the settings and shows the before",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();
    auto none_scheme = tls_create_body();
    none_scheme["auth_scheme"] = "none";
    none_scheme.erase("credential");
    const auto id = h.create(none_scheme);
    const auto before = h.stored(id);
    REQUIRE(before.spec.tls.has_value());
    const auto digest = tls_trust_digest(*before.spec.tls);
    REQUIRE(digest.has_value());

    // Scheme none has no credential, so nothing has to be sent with the change.
    auto remove = replace_body(before);
    remove["tls"] = nullptr;
    h.audit.clear();
    const auto put = h.call("PUT", path_of(id), remove.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK_FALSE(h.stored(id).spec.tls.has_value());
    CHECK(json::parse(put->body)["data"]["tls"].is_null());
    REQUIRE(h.audit.size() == 2);
    for (const auto& row : h.audit) {
        CHECK(words_after(row.detail, " tls=") == "none");
        CHECK(words_after(row.detail, " tls_before=") ==
              "ca:1,pins:2,min:1.3,trust:" + digest->substr(0, 16));
    }
}

TEST_CASE("outbound connection routes[pg]: a change of the bundle or the pins needs the credential",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();
    const auto id = h.create(tls_create_body());

    const auto refuses = [&](json body) {
        const auto before = h.stored(id);
        h.audit.clear();
        const auto res = h.call("PUT", path_of(id), body.dump());
        INFO(res->body);
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "credential_required");
        REQUIRE_FALSE(h.audit.empty());
        CHECK(h.audit.back().result == "denied");
        CHECK(h.stored(id).spec == before.spec);
        CHECK(h.stored(id).revision == before.revision);
    };

    // One pin more, a pin fewer, and the settings removed.
    auto more = tls_replace_body(h.stored(id));
    more["tls"]["spki_pins"].push_back(kTlsPinC);
    refuses(more);
    auto fewer = tls_replace_body(h.stored(id));
    fewer["tls"]["spki_pins"] = json::array({kTlsPinA});
    refuses(fewer);
    auto removed = replace_body(h.stored(id));
    removed["tls"] = nullptr;
    refuses(removed);

    // The same change with the credential in the replace is made.
    more["credential"] = {{"secret", "tok-new-654321"}};
    const auto done = h.call("PUT", path_of(id), more.dump());
    INFO(done->body);
    REQUIRE(done->status == 200);
    const auto widened = h.stored(id);
    REQUIRE(widened.spec.tls.has_value());
    CHECK(widened.spec.tls->spki_pins.size() == 3);
    CHECK(h.audit.back().detail.find("credential=set") != std::string::npos);
    CHECK(h.audit.back().detail.find(" tls=ca:1,pins:3,") != std::string::npos);
    CHECK(h.audit.back().detail.find(" tls_before=ca:1,pins:2,") != std::string::npos);

    // The floor alone is not part of what the credential is bound to: no credential is needed.
    auto floor = tls_replace_body(h.stored(id));
    floor["tls"]["min_version"] = "1.2";
    h.audit.clear();
    const auto lowered = h.call("PUT", path_of(id), floor.dump());
    INFO(lowered->body);
    REQUIRE(lowered->status == 200);
    const auto relaxed = h.stored(id);
    REQUIRE(relaxed.spec.tls.has_value());
    CHECK(relaxed.spec.tls->min_version == TlsFloor::Tls12);
    REQUIRE_FALSE(h.audit.empty());
    CHECK(h.audit.back().detail.find("credential=kept") != std::string::npos);
}

TEST_CASE("outbound connection routes[pg]: a bad tls body is refused without echo",
          "[pg][outbound_connection_routes][outbound_tls]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body());
    const std::string marker = "zzz-key-marker";
    const std::string key_block =
        "-----BEGIN PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----\n";

    struct Case {
        json tls;
        const char* reason;
        const char* message;
    };
    const std::vector<Case> cases{
        {json{{"ca_pem", key_block}}, "bad_body", "tls.ca_pem must hold only PEM certificates"},
        {json{{"ca_pem", fv::shared_test_pki().ca_pem + key_block}}, "bad_body",
         "tls.ca_pem must hold only PEM certificates"},
        {json{{"ca_pem", fv::shared_test_pki().leaf_cert_pem}}, "bad_body",
         "tls.ca_pem holds a certificate that is not a certificate authority"},
        {json{{"spki_pins", json::array({marker})}}, "bad_body",
         "tls.spki_pins entries must each be the Base64 text of a SHA-256 value (44 characters)"},
        {json{{"min_version", "1.1"}}, "bad_body", "tls.min_version must be 1.2 or 1.3"},
        {json{{marker, 1}}, "bad_body",
         "tls must be null or an object with optional ca_pem, spki_pins, min_version, "
         "client_cert_pem and client_key"},
        {json{{"client_cert_pem", key_block}, {"client_key", "vendor-a"}}, "bad_body",
         "tls.client_cert_pem must hold only PEM certificates"},
        // The certificate is judged first, so a usable one is needed for the key name to be.
        {json{{"client_cert_pem", yuzu::test::make_client_material().cert_pem},
              {"client_key", key_block}},
         "bad_body",
         "tls.client_key must be a name of 1 to 64 characters from a-z, 0-9, - and _, starting "
         "with a letter or a digit"},
        {json{{"client_key", "vendor-a"}}, "bad_body",
         "tls.client_cert_pem and tls.client_key must be sent together"},
        // Every member at its default: well formed, but no settings at all.
        {json::object(), "bad_tls",
         "tls settings are not valid: set a CA bundle, a pin, a client certificate or "
         "min_version 1.3, or send null"},
        {json{{"min_version", "1.2"}}, "bad_tls",
         "tls settings are not valid: set a CA bundle, a pin, a client certificate or "
         "min_version 1.3, or send null"},
    };
    for (std::size_t i = 0; i < cases.size(); ++i) {
        INFO("case " << i);
        auto create = create_body("refused");
        create["tls"] = cases[i].tls;
        auto replace = replace_body(h.stored(id));
        replace["tls"] = cases[i].tls;
        struct Request {
            std::string method;
            std::string path;
            json body;
        };
        const std::vector<Request> requests{{"POST", kBase, create}, {"PUT", path_of(id), replace}};
        for (const auto& request : requests) {
            h.audit.clear();
            const auto res = h.call(request.method, request.path, request.body.dump());
            CHECK(res->status == 400);
            CHECK(reason_of(*res) == cases[i].reason);
            CHECK(message_of(*res) == cases[i].message);
            CHECK(res->body.find(marker) == std::string::npos);
            CHECK(res->body.find("BEGIN") == std::string::npos);
            REQUIRE(h.audit.size() == 1);
            CHECK(h.audit[0].result == "denied");
            CHECK(h.audit[0].detail.find(marker) == std::string::npos);
            CHECK(h.audit[0].detail.find("BEGIN") == std::string::npos);
        }
    }
    CHECK(h.count() == 1);
    CHECK_FALSE(h.stored(id).spec.tls.has_value());
}

TEST_CASE("outbound connection routes[pg]: an oauth connection takes tls settings",
          "[pg][outbound_connection_routes][outbound_tls][outbound_oauth]") {
    Harness h;
    h.start();
    auto body = oauth_create_body();
    body["tls"] = tls_object("1.2");
    const auto made = h.call("POST", kBase, body.dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    const auto data = json::parse(made->body)["data"];
    const auto id = data.at("id").get<std::int64_t>();
    CHECK(data.at("oauth").at("token_host") == "auth.example.com");
    CHECK(data.at("tls").at("min_version") == "1.2");
    CHECK(h.stored(id).spec.tls.has_value());

    // A replace that leaves tls out is refused here too; with tls null and the credential it works.
    CHECK(h.call("PUT", path_of(id), oauth_replace_body(h.stored(id)).dump())->status == 409);
    auto remove = oauth_replace_body(h.stored(id));
    remove["tls"] = nullptr;
    remove["credential"] = {{"user", "client-id-1"}, {"secret", "client-secret-value"}};
    const auto put = h.call("PUT", path_of(id), remove.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK_FALSE(h.stored(id).spec.tls.has_value());
}

// ---- client certificate and key name ----
namespace {

/// The `tls` object that names the fixture's certificate and key.
json client_tls_object(const yuzu::test::ClientIdentityFixture& fixture) {
    const auto settings = fixture.settings();
    return json{{"client_cert_pem", settings.client_cert_pem}, {"client_key", settings.client_key}};
}

/// Does any text of `texts` hold one of the fixture's secrets (the key's first Base64 line, the
/// key folder) or a private key block?
bool shows_secret(const yuzu::test::ClientIdentityFixture& fixture,
                  const std::vector<std::string>& texts) {
    for (const auto& text : texts) {
        if (text.find("PRIVATE KEY") != std::string::npos)
            return true;
        for (const auto& secret : fixture.secrets())
            if (text.find(secret) != std::string::npos)
                return true;
    }
    return false;
}

} // namespace

TEST_CASE("outbound connection routes[pg]: a client certificate is loaded once, before the host "
          "lookup and the store write, then stored, shown and audited",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    LogCapture logs;
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    h.start();
    std::atomic<int> lookups_at_load{-1};
    std::atomic<std::size_t> stored_at_load{99};
    source.on_load = [&] {
        lookups_at_load = h.lookups->load();
        const auto rows = h.pg.store->list();
        stored_at_load = rows ? rows->size() : 98;
    };

    auto body = create_body("mtls");
    body["tls"] = client_tls_object(fixture);
    const auto made = h.call("POST", kBase, body.dump());
    INFO(made->body);
    REQUIRE(made->status == 201);
    CHECK(source.loads() == 1);
    CHECK(lookups_at_load == 0);
    CHECK(stored_at_load == 0);
    CHECK(h.lookups->load() >= 1);
    REQUIRE(source.asked().size() == 1);
    CHECK(source.asked()[0].client_key == fixture.key_name());
    CHECK(source.asked()[0].client_cert_pem == fixture.settings().client_cert_pem);

    const auto data = json::parse(made->body)["data"];
    const auto id = data.at("id").get<std::int64_t>();
    const auto stored = h.stored(id).spec.tls;
    REQUIRE(stored.has_value());
    CHECK(stored->client_cert_pem == fixture.settings().client_cert_pem);
    CHECK(stored->client_key == fixture.key_name());
    const auto info = describe_client_certificate(stored->client_cert_pem);
    REQUIRE(info.has_value());
    const auto& view = data.at("tls");
    CHECK(view.at("client_cert_pem") == stored->client_cert_pem);
    CHECK(view.at("client_key") == fixture.key_name());
    CHECK(view.at("client_certificate").at("sha256") == info->sha256);
    CHECK(view.at("client_certificate").at("not_before") == info->not_before);
    CHECK(view.at("client_certificate").at("not_after") == info->not_after);
    CHECK(json::parse(h.get("/" + std::to_string(id))->body)["data"] == data);

    // Both rows name the digest start, the key's name and the end; none holds the text.
    REQUIRE(h.audit.size() == 2);
    const std::string words = ",client_cert:" + info->sha256.substr(0, 16) + ",client_key:" +
                              fixture.key_name() +
                              ",client_cert_not_after:" + std::to_string(info->not_after) + " ";
    std::vector<std::string> rows;
    for (const auto& row : h.audit) {
        CHECK(row.detail.find(words) != std::string::npos);
        CHECK(row.detail.find("BEGIN") == std::string::npos);
        rows.push_back(row.line());
    }
    CHECK_FALSE(shows_secret(fixture, rows));
    CHECK_FALSE(shows_secret(fixture, {made->body, logs.text()}));
}

TEST_CASE("outbound connection routes[pg]: a client certificate whose key cannot be used is refused "
          "before anything is looked up or stored",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    LogCapture logs;
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    h.start();
    const auto id = h.create(create_body("plain"));
    const auto before = h.stored(id);

    struct Case {
        const char* what;
        std::function<void()> break_it;
        std::function<void()> mend_it;
        ClientIdentityFault fault;
    };
    const std::vector<Case> cases{
        {"the key file is missing", [&] { fixture.remove_key(); }, [&] { fixture.write_key(); },
         ClientIdentityFault::KeyUnavailable},
        {"the key file is open to its group", [&] { fixture.loosen_key(); },
         [&] { fixture.write_key(); }, ClientIdentityFault::KeyUnavailable},
        {"the certificate has expired", [&] { fixture.expire(); }, [&] { fixture.unexpire(); },
         ClientIdentityFault::CertificateExpired},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        c.break_it();
        auto create = create_body("mtls");
        create["tls"] = client_tls_object(fixture);
        auto replace = replace_body(before);
        replace["tls"] = client_tls_object(fixture);
        struct Request {
            std::string method;
            std::string path;
            json body;
        };
        const std::vector<Request> requests{{"POST", kBase, create}, {"PUT", path_of(id), replace}};
        for (const auto& request : requests) {
            INFO(request.method);
            h.audit.clear();
            const int loads = source.loads();
            const int lookups = h.lookups->load();
            const auto res = h.call(request.method, request.path, request.body.dump());
            CHECK(res->status == 400);
            CHECK(reason_of(*res) == "bad_client_key");
            CHECK(message_of(*res) == client_identity_fault_text(c.fault));
            CHECK(source.loads() == loads + 1);
            CHECK(h.lookups->load() == lookups);
            REQUIRE(h.audit.size() == 1);
            CHECK(h.audit[0].result == "denied");
            CHECK(h.audit[0].detail.find("reason=bad_client_key") != std::string::npos);
            CHECK_FALSE(shows_secret(fixture, {res->body, h.audit[0].line(), logs.text()}));
        }
        c.mend_it();
    }
    CHECK(h.count() == 1);
    CHECK(h.stored(id).spec == before.spec);
    CHECK(h.stored(id).revision == before.revision);
    // Mended, the same write goes through.
    auto create = create_body("mtls");
    create["tls"] = client_tls_object(fixture);
    CHECK(h.call("POST", kBase, create.dump())->status == 201);
}

TEST_CASE("outbound connection routes[pg]: with a client certificate and an unreadable own-address "
          "set, the key is judged first and each refusal writes one row",
          "[pg][outbound_connection_routes][outbound_client_cert][outbound_address_rules]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    OwnSet own;
    own.unknown = true;
    Harness h;
    h.identities = &source;
    h.rules = own.rules();
    h.start();
    auto body = create_body("mtls");
    body["tls"] = client_tls_object(fixture);

    // Both faults: the key answers, before any lookup or read of the own set.
    fixture.remove_key();
    const auto both = h.call("POST", kBase, body.dump());
    INFO(both->body);
    CHECK(both->status == 400);
    CHECK(reason_of(*both) == "bad_client_key");
    CHECK(h.lookups->load() == 0);
    CHECK(own.reads == 0);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "denied");

    // The key mended: the own set answers.
    fixture.write_key();
    h.audit.clear();
    const auto blind = h.call("POST", kBase, body.dump());
    INFO(blind->body);
    CHECK(blind->status == 503);
    CHECK(reason_of(*blind) == "own_addresses_unavailable");
    CHECK(own.reads == 1);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "failure");
    CHECK(h.count() == 0);
}

TEST_CASE("outbound connection routes[pg]: a client certificate with no key source is a 503 and "
          "stores nothing",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture fixture;
    Harness h; // identities stays null
    h.start();
    auto body = create_body("mtls");
    body["tls"] = client_tls_object(fixture);
    const auto res = h.call("POST", kBase, body.dump());
    INFO(res->body);
    CHECK(res->status == 503);
    CHECK(reason_of(*res) == "client_key_source_unavailable");
    CHECK(h.count() == 0);
    CHECK(h.lookups->load() == 0);
    REQUIRE(h.audit.size() == 1);
    CHECK(h.audit[0].result == "failure");
    CHECK(h.audit[0].detail.find("reason=client_key_source_unavailable") != std::string::npos);
    CHECK_FALSE(shows_secret(fixture, {res->body, h.audit[0].line()}));

    // A write that names no client certificate needs no source.
    CHECK(h.call("POST", kBase, create_body("plain").dump())->status == 201);
    auto pins_only = create_body("pinned");
    pins_only["tls"] = json{{"spki_pins", json::array({kTlsPinA})}};
    CHECK(h.call("POST", kBase, pins_only.dump())->status == 201);
}

TEST_CASE("outbound connection routes[pg]: a credential test whose client key or certificate "
          "cannot be used answers 409 and calls nobody",
          "[pg][outbound_connection_routes][outbound_trial][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    LogCapture logs;
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    auto& transport = h.use_scripted();
    h.start();

    // The token endpoint is at the connection's own host and port, so the test carries the client
    // certificate and reads its key.
    auto body = oauth_create_body("mtls_trial");
    body["port"] = 443;
    body["oauth"]["token_host"] = "records.example.com";
    body["oauth"]["token_port"] = 443;
    body["tls"] = client_tls_object(fixture);
    const auto id = h.create(body);
    REQUIRE(h.call("POST", credential_path_of(id, "stage"),
                   stage_body(h.stored(id), kStagedSecret, kStagedUser).dump())
                ->status == 200);
    const auto before = h.stored(id);

    struct Case {
        const char* what;
        std::function<void()> break_it;
        std::function<void()> mend_it;
        const char* reason;
    };
    const std::vector<Case> cases{
        {"the key file is missing", [&] { fixture.remove_key(); }, [&] { fixture.write_key(); },
         "client_key_unavailable"},
        {"the key file is open to its group", [&] { fixture.loosen_key(); },
         [&] { fixture.write_key(); }, "client_key_unavailable"},
        {"the certificate has expired", [&] { fixture.expire(); }, [&] { fixture.unexpire(); },
         "client_certificate_expired"},
    };
    for (const auto& c : cases) {
        INFO(c.what);
        c.break_it();
        h.audit.clear();
        const int loads = source.loads();
        const auto res = run_test(h, id);
        INFO(res->body);
        CHECK(res->status == 409);
        CHECK(reason_of(*res) == c.reason);
        CHECK(source.loads() == loads + 1);
        CHECK(transport.calls == 0);
        // The attempted row, then an outcome row that is a failure and not a caller's denial.
        CHECK(h.results(kTestOp) == std::vector<std::string>{"attempted", "failure"});
        REQUIRE(h.audit.size() == 2);
        CHECK(h.audit[1].detail.find("reason=" + std::string{c.reason}) != std::string::npos);
        CHECK_FALSE(shows_secret(
            fixture, {res->body, h.audit[0].line(), h.audit[1].line(), logs.text()}));
        const auto now = h.stored(id);
        CHECK(now.revision == before.revision);
        CHECK(now.next_revision == before.next_revision);
        CHECK(now.next_staged_at == before.next_staged_at);
        c.mend_it();
    }
    // No call was made, so the minute is not used: mended, the same test runs at once.
    h.audit.clear();
    const auto mended = run_test(h, id);
    INFO(mended->body);
    CHECK(mended->status == 200);
    CHECK(transport.calls == 1);
}

TEST_CASE("outbound connection routes[pg]: a replace says what becomes of a client certificate, "
          "and null removes both parts",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    h.start();
    auto body = create_body("mtls");
    body["tls"] = client_tls_object(fixture);
    const auto id = h.create(body);
    const auto before = h.stored(id);
    const auto info = describe_client_certificate(before.spec.tls->client_cert_pem);
    REQUIRE(info.has_value());
    int loads = source.loads();
    h.audit.clear();

    // Left out: 409 tls_required, the key is not read, nothing changes.
    const auto left_out = h.call("PUT", path_of(id), replace_body(before).dump());
    CHECK(left_out->status == 409);
    CHECK(reason_of(*left_out) == "tls_required");
    CHECK(source.loads() == loads);
    CHECK(h.stored(id).spec == before.spec);
    CHECK(h.stored(id).revision == before.revision);

    // Stated as it is: the key is read once and the credential is kept.
    h.audit.clear();
    const auto kept = h.call("PUT", path_of(id), tls_replace_body(before).dump());
    INFO(kept->body);
    REQUIRE(kept->status == 200);
    CHECK(source.loads() == loads + 1);
    CHECK(h.stored(id).spec.tls == before.spec.tls);
    REQUIRE_FALSE(h.audit.empty());
    CHECK(h.audit.back().detail.find("credential=kept") != std::string::npos);
    CHECK(h.audit.back().detail.find("tls_before") == std::string::npos);
    loads = source.loads();

    // Null removes the certificate and the key name together; no key is read, and the credential
    // is not asked for again because a client certificate decides who we are, not who gets it.
    auto remove = replace_body(h.stored(id));
    remove["tls"] = nullptr;
    h.audit.clear();
    const auto put = h.call("PUT", path_of(id), remove.dump());
    INFO(put->body);
    REQUIRE(put->status == 200);
    CHECK(source.loads() == loads);
    CHECK_FALSE(h.stored(id).spec.tls.has_value());
    CHECK(json::parse(put->body)["data"]["tls"].is_null());
    REQUIRE_FALSE(h.audit.empty());
    for (const auto& row : h.audit) {
        CHECK(words_after(row.detail, " tls=") == "none");
        CHECK(words_after(row.detail, " tls_before=").find("client_cert:" + info->sha256.substr(0, 16)) !=
              std::string::npos);
    }
}

namespace {

/// An EC P-256 certificate issued by another name and signed with SHA-1: its chain, written as it
/// is, holds a certificate that is not self-signed and has a weak signature.
std::string sha1_issued_certificate() {
    using namespace yuzu::test::client_fixture_detail;
    const Owned<EVP_PKEY> key{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
    const Owned<EVP_PKEY> signer{EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256")};
    const Owned<X509> x{X509_new()};
    REQUIRE((key && signer && x));
    constexpr long kDay = 86400;
    X509_set_version(x.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 3);
    X509_gmtime_adj(X509_getm_notBefore(x.get()), -kDay);
    X509_gmtime_adj(X509_getm_notAfter(x.get()), 365 * kDay);
    X509_set_pubkey(x.get(), key.get());
    const auto name_of = [](X509_NAME* name, const char* cn) {
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    };
    name_of(X509_get_subject_name(x.get()), "yuzu-test-client");
    name_of(X509_get_issuer_name(x.get()), "yuzu-test-authority");
    const auto add = [&x](int nid, const char* value) {
        const Owned<X509_EXTENSION> ext{X509V3_EXT_conf_nid(nullptr, nullptr, nid, value)};
        REQUIRE(ext);
        REQUIRE(X509_add_ext(x.get(), ext.get(), -1) == 1);
    };
    add(NID_basic_constraints, "critical,CA:FALSE");
    add(NID_key_usage, "critical,digitalSignature");
    add(NID_ext_key_usage, "clientAuth");
    REQUIRE(X509_sign(x.get(), signer.get(), EVP_sha1()) > 0);
    const Owned<BIO> bio{BIO_new(BIO_s_mem())};
    REQUIRE((bio && PEM_write_bio_X509(bio.get(), x.get()) == 1));
    return bio_text(bio.get());
}

} // namespace

TEST_CASE("outbound connection routes[pg]: a client certificate signed with SHA-1 is 400 bad_body at "
          "create and at replace, and stores nothing",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    Harness h;
    h.start();
    const auto id = h.create(create_body("plain"));
    const auto before = h.stored(id);
    const json tls{{"client_cert_pem", sha1_issued_certificate()}, {"client_key", "vendor-a"}};
    auto create = create_body("mtls");
    create["tls"] = tls;
    auto replace = replace_body(before);
    replace["tls"] = tls;
    for (const auto& [method, path, request] :
         {std::tuple{std::string{"POST"}, std::string{kBase}, create},
          std::tuple{std::string{"PUT"}, path_of(id), replace}}) {
        INFO(method);
        h.audit.clear();
        const auto res = h.call(method, path, request.dump());
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "bad_body");
        CHECK(message_of(*res) ==
              "tls.client_cert_pem: the first certificate must be allowed for client use and hold an "
              "RSA key of 2048 bits or more, an EC key on P-256, P-384 or P-521, or an Ed25519 key; "
              "no certificate that is not self-signed may be signed with SHA-1 or MD5");
        CHECK(res->body.find("BEGIN") == std::string::npos);
    }
    CHECK(h.count() == 1);
    CHECK(h.stored(id).spec == before.spec);
}

TEST_CASE("outbound connection routes[pg]: a pair that load refuses is 400 bad_client_key at create "
          "and at replace, and stores nothing",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    h.start();
    const auto id = h.create(create_body("plain"));
    const auto before = h.stored(id);
    // The key file is sound; the source refuses the pair, as it does one the TLS library will not use.
    source.fail_with(ClientIdentityFault::KeyUnavailable);

    auto create = create_body("mtls");
    create["tls"] = client_tls_object(fixture);
    auto replace = replace_body(before);
    replace["tls"] = client_tls_object(fixture);
    for (const auto& [method, path, request] :
         {std::tuple{std::string{"POST"}, std::string{kBase}, create},
          std::tuple{std::string{"PUT"}, path_of(id), replace}}) {
        INFO(method);
        h.audit.clear();
        const auto res = h.call(method, path, request.dump());
        CHECK(res->status == 400);
        CHECK(reason_of(*res) == "bad_client_key");
        CHECK(message_of(*res) == client_identity_fault_text(ClientIdentityFault::KeyUnavailable));
        REQUIRE(h.audit.size() == 1);
        CHECK(h.audit[0].result == "denied");
    }
    CHECK(h.count() == 1);
    CHECK(h.stored(id).spec == before.spec);
    CHECK(h.stored(id).revision == before.revision);
}

TEST_CASE("outbound connection routes[pg]: a stored client chain that the write policy refuses is "
          "listed and shown, and a replace that sends it back is a bad certificate",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture fixture;
    yuzu::test::CountingIdentitySource source{fixture.source()};
    Harness h;
    h.identities = &source;
    h.start();
    const auto plain = h.create(create_body("plain"));
    auto body = create_body("mtls");
    body["tls"] = client_tls_object(fixture);
    const auto id = h.create(body);

    // Our certificate twice: in canonical form, but the second is no authority that signed the first.
    {
        pg::PgConn conn{PQconnectdb(h.pg.db->dsn().c_str())};
        REQUIRE(PQstatus(conn.get()) == CONNECTION_OK);
        pg::PgResult changed{PQexec(
            conn.get(), ("UPDATE outbound_connection_store.connection_tls SET client_cert_pem = "
                         "client_cert_pem || client_cert_pem WHERE connection_id = " +
                         std::to_string(id))
                            .c_str())};
        REQUIRE(changed.ok());
    }
    const auto stored = h.stored(id);
    REQUIRE(stored.spec.tls.has_value());
    REQUIRE(validate_tls(*stored.spec.tls) == TlsFault::ClientChainOrder);
    const auto info = describe_client_certificate(stored.spec.tls->client_cert_pem);
    REQUIRE(info.has_value());

    h.audit.clear();
    const auto got = h.get("/" + std::to_string(id));
    INFO(got->body);
    REQUIRE(got->status == 200);
    const auto view = json::parse(got->body)["data"]["tls"];
    CHECK(view.at("client_cert_pem") == stored.spec.tls->client_cert_pem);
    CHECK(view.at("client_certificate").at("sha256") == info->sha256);
    CHECK(view.at("client_certificate").at("not_after") == info->not_after);

    const auto listed = h.get();
    INFO(listed->body);
    REQUIRE(listed->status == 200);
    const auto rows = json::parse(listed->body)["data"];
    CHECK(rows.at("total") == 2);
    CHECK(h.get("/" + std::to_string(plain))->status == 200);

    // Sending the chain back is a write: the policy applies and the text names the certificate.
    const int loads = source.loads();
    const auto put = h.call("PUT", path_of(id), tls_replace_body(stored).dump());
    CHECK(put->status == 400);
    CHECK(reason_of(*put) == "bad_body");
    CHECK(message_of(*put) ==
          "tls.client_cert_pem must hold the certificate first, then each certificate authority "
          "that issued the one before it");
    CHECK(source.loads() == loads);
    CHECK(h.stored(id).spec == stored.spec);
}

TEST_CASE("outbound connection routes[pg]: a private key pasted into the client fields is refused "
          "and never repeated",
          "[pg][outbound_connection_routes][outbound_tls][outbound_client_cert][security]") {
    LogCapture logs;
    const std::string marker = "zzz-client-key-marker";
    const std::string key_block =
        "-----BEGIN PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----\n";
    Harness h;
    h.start();
    const auto id = h.create(create_body("plain"));
    const auto before = h.stored(id);
    const std::vector<json> tls_objects{
        json{{"client_cert_pem", key_block}, {"client_key", "vendor-a"}},
        json{{"client_cert_pem", key_block + "\n"}, {"client_key", key_block}},
        json{{"client_cert_pem", "x"}, {"client_key", key_block}},
    };
    for (const auto& tls : tls_objects) {
        auto create = create_body("pasted");
        create["tls"] = tls;
        auto replace = replace_body(before);
        replace["tls"] = tls;
        for (const auto& [method, path, request] :
             {std::tuple{std::string{"POST"}, std::string{kBase}, create},
              std::tuple{std::string{"PUT"}, path_of(id), replace}}) {
            h.audit.clear();
            const auto res = h.call(method, path, request.dump());
            CHECK(res->status == 400);
            CHECK(reason_of(*res) == "bad_body");
            CHECK(res->body.find(marker) == std::string::npos);
            CHECK(res->body.find("BEGIN") == std::string::npos);
            REQUIRE(h.audit.size() == 1);
            CHECK(h.audit[0].line().find(marker) == std::string::npos);
            CHECK(h.audit[0].line().find("BEGIN") == std::string::npos);
        }
    }
    CHECK(logs.text().find(marker) == std::string::npos);
    CHECK(h.count() == 1);
    CHECK(h.stored(id).spec == before.spec);
}
