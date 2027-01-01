/**
 * test_outbound_sender_token.cpp -- PR 3.1 (outbound REST engine): the sender's use of an OAuth 2.0
 * client credentials connection. The sender runs over a fake store and a fake audit sink with its
 * real OAuthTokenSource, and one fake transport that answers both the token endpoint and the
 * resource, told apart by host. No Postgres, no network.
 *
 * What is pinned here: where in the attempt the token is acquired, what each kind of token fault
 * does (a hold, no intent, no attempt row, the connection held in the pacer), that a token is
 * injected as a bearer header and wiped, what a 401 does to the token (the one early retry per
 * token the pack's rule allows, the full hold otherwise), and that no client credential or access
 * token reaches an audit row, a log line, a metric or a settle record. The token source itself
 * (parser, cache, single flight) is tested in test_outbound_token.cpp.
 */
#include "outbound_sender.hpp"

#include "outbound_credential_injection.hpp" // detail::append_base64
#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_request_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using S = RequestState;

namespace {

std::string token_pack_json() {
    return std::string{R"json({
  "pack_format": 1, "registry_version": )json"} +
           std::to_string(kOutboundRegistryVersion) + R"json(, "name": "example_api", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 400, "outcome": "rejected"},
              {"status_lo": 401, "status_hi": 401, "outcome": "auth_failed"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "create_plain", "effect": "mutation", "method": "post",
    "path_segments": ["api", "plain"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "create_none", "effect": "mutation", "method": "post",
    "path_segments": ["api", "none"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 401, "status_hi": 401, "outcome": "auth_failed"}],
    "guarantee": {"class": "none"}}]
})json";
}

DefinitionCatalogue make_catalogue() {
    std::vector<Pack> packs;
    auto pack = parse_pack(token_pack_json());
    if (!pack)
        throw std::runtime_error("fixture pack refused at " + pack.error().where);
    packs.push_back(std::move(*pack));
    return DefinitionCatalogue{std::move(packs)};
}

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";
constexpr const char* kAttemptToken = "99999999-8888-7777-6666-555555555555";
constexpr const char* kClientId = "client-id-abc";
constexpr const char* kClientSecret = "client-secret-xyz";
constexpr const char* kTitle = "TITLE-VALUE-123";
constexpr const char* kVendorText = "VENDOR-TEXT-DO-NOT-LEAK";
constexpr const char* kTokenPrefix = "ACCESS-TOKEN-VALUE-";
constexpr std::size_t kTokenLength = 20; // kTokenPrefix plus one digit
constexpr const char* kRefused = "yuzu_server_outbound_authorization_refused_total";
constexpr const char* kRejections = "yuzu_server_outbound_token_rejections_total";

std::string token_text(int n) {
    return std::string{kTokenPrefix} + std::to_string(n);
}
std::string bearer(int n) {
    return "Bearer " + token_text(n);
}

class FakeBackend final : public SenderBackend {
public:
    std::vector<std::string>* log = nullptr;
    std::vector<RequestRecord> queue;
    std::expected<Connection, ConnectionError> conn;
    std::optional<ConnectionError> credential_error; ///< empty: the client credentials open
    int credential_opens = 0;
    std::vector<SettleSpec> settles;
    std::vector<ReleaseSpec> releases;

    void note(const std::string& what) const {
        if (log)
            log->push_back(what);
    }

    bool open() const override { return true; }
    RequestResult<std::vector<std::string>> expire_due(std::size_t) override {
        note("expire");
        return std::vector<std::string>{};
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t, const LeaderFence&) override {
        note("reclaim");
        return ReclaimCounts{};
    }
    RequestResult<std::optional<RequestRecord>> claim_next(const LeaderFence&, std::chrono::seconds,
                                                           std::span<const std::int64_t>) override {
        note("claim");
        if (queue.empty())
            return std::optional<RequestRecord>{};
        auto r = queue.front();
        queue.erase(queue.begin());
        return std::optional<RequestRecord>{std::move(r)};
    }
    RequestResult<bool> record_send_intent(std::string_view, std::string_view, const LeaderFence&,
                                           std::optional<std::chrono::seconds>) override {
        note("intent");
        return true;
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t, const LeaderFence&) override {
        return std::size_t{0};
    }
    RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence&, std::span<const std::int64_t>) override {
        return std::optional<DuplicateLook>{}; // no delivered request is waiting for a look
    }
    RequestResult<bool> record_duplicate_step(const LeaderFence&, std::string_view,
                                              const DuplicateStep&) override {
        return false;
    }
    RequestResult<bool> settle(std::string_view, std::string_view, const SettleSpec& spec,
                               const LeaderFence&) override {
        note("settle");
        settles.push_back(spec);
        return true;
    }
    RequestResult<bool> release_unsent(std::string_view, std::string_view, const ReleaseSpec& spec,
                                       const LeaderFence&) override {
        note("release");
        releases.push_back(spec);
        return true;
    }
    RequestResult<bool> record_late_result(std::string_view, std::string_view,
                                           std::string_view) override {
        note("late");
        return true;
    }
    RequestResult<bool> mark_audit_written(std::string_view, std::int32_t,
                                           std::string_view) override {
        note("mark");
        return true;
    }
    RequestResult<std::int64_t> count_audit_owed() const override { return 0; }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override { return 0; }
    std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
        return conn;
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection&) const override {
        auto* self = const_cast<FakeBackend*>(this);
        ++self->credential_opens;
        note("open_credential");
        if (credential_error)
            return std::unexpected(*credential_error);
        const std::string user = kClientId;
        const std::string secret = kClientSecret;
        yuzu::server::SecureBuffer buf(user.size() + secret.size());
        std::copy(user.begin(), user.end(), buf.data());
        std::copy(secret.begin(), secret.end(), buf.data() + user.size());
        return OpenedCredential{std::move(buf), 0, user.size(), user.size(), secret.size()};
    }
};

SendResult definite(int status, const std::string& body) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = body;
    r.core.response_headers = {{"Content-Type", "application/json"}};
    return r;
}

/// One transport for both destinations: a request to the token host is the token endpoint's, any
/// other is the resource's. The token endpoint is scripted by its fields; the resource answers
/// from `resource_statuses` and then 201.
class RoutedTransport final : public OutboundTransport {
public:
    std::vector<std::string>* log = nullptr;
    // The token endpoint.
    int token_status = 200;
    std::string token_type = "Bearer";
    std::string token_error_body = "{}"; ///< the body of a non-200 answer
    std::string token_raw_body;          ///< when set, the body of the 200 answer as it is
    bool token_throws = false;
    int token_calls = 0;
    int tokens_issued = 0;
    std::vector<PreparedRequest> token_requests;
    // The resource.
    std::deque<int> resource_statuses;
    int resource_sends = 0;
    std::vector<PreparedRequest> resource_requests;

    static bool is_token(const PreparedRequest& request) {
        return request.url.find("://login") != std::string::npos &&
               request.url.find("/oauth/token") != std::string::npos;
    }

    SendResult send(const PreparedRequest& request, Deadline) override {
        if (is_token(request)) {
            ++token_calls;
            if (log)
                log->push_back("send:token");
            token_requests.push_back(request);
            if (token_throws)
                throw std::runtime_error("token transport blew up");
            if (token_status != 200)
                return definite(token_status, token_error_body);
            if (!token_raw_body.empty())
                return definite(200, token_raw_body);
            ++tokens_issued;
            return definite(200, R"({"access_token":")" + token_text(tokens_issued) +
                                     R"(","token_type":")" + token_type +
                                     R"(","expires_in":1800})");
        }
        ++resource_sends;
        if (log)
            log->push_back("send:resource");
        resource_requests.push_back(request);
        int status = 201;
        if (!resource_statuses.empty()) {
            status = resource_statuses.front();
            resource_statuses.pop_front();
        }
        return definite(status, status == 201 ? R"({"id":"abc"})" : "{}");
    }
};

class FakeAuthority final : public SubmitterAuthority {
public:
    AuthorityVerdict check(std::string_view) const override { return AuthorityVerdict::Permitted; }
};

/// Captures what the sender logs for the life of the object.
class LogCapture {
public:
    LogCapture() {
        auto logger = std::make_shared<spdlog::logger>(
            "outbound_sender_token_test",
            std::make_shared<spdlog::sinks::ostream_sink_mt>(stream_));
        logger->set_level(spdlog::level::trace);
        saved_ = spdlog::default_logger();
        spdlog::set_default_logger(logger);
        logger_ = logger;
    }
    LogCapture(const LogCapture&) = delete;
    LogCapture& operator=(const LogCapture&) = delete;
    ~LogCapture() { spdlog::set_default_logger(saved_); }
    [[nodiscard]] std::string text() {
        logger_->flush();
        return stream_.str();
    }

private:
    std::ostringstream stream_;
    std::shared_ptr<spdlog::logger> logger_;
    std::shared_ptr<spdlog::logger> saved_;
};

std::string base64_of(std::string_view s) {
    std::string out;
    yuzu::server::outbound::detail::append_base64(out, s);
    return out;
}

std::string hex_of(std::string_view s, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    for (const char c : s) {
        out += digits[static_cast<unsigned char>(c) >> 4];
        out += digits[static_cast<unsigned char>(c) & 0xF];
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

/// The raw, Base64, URL-encoded and hex spellings of a secret value.
std::vector<std::string> spellings_of(std::string_view value) {
    return {std::string{value}, base64_of(value), url_encoded_of(value), hex_of(value, false),
            hex_of(value, true)};
}

struct Rig {
    std::vector<std::string> log;
    FakeBackend backend;
    RoutedTransport transport;
    FakeAuthority authority;
    DefinitionCatalogue catalogue = make_catalogue();
    yuzu::MetricsRegistry metrics;
    std::vector<SubmitAuditRow> rows;
    std::string fail_action; ///< the audit action whose write fails
    std::chrono::steady_clock::time_point clock = std::chrono::steady_clock::now();
    std::vector<std::string> wiped_values; ///< the injected header value after the wipe
    std::unique_ptr<OutboundSender> sender;

    /// `oauth`: the connection authenticates with the client credentials grant; false makes it a
    /// static bearer connection (the token endpoint is then never asked).
    explicit Rig(bool oauth = true, const ClientIdentitySource* identities = nullptr) {
        backend.log = &log;
        transport.log = &log;
        Connection c;
        c.id = 7;
        c.revision = 4;
        c.spec.slug = "records";
        c.spec.host = "records.example.com";
        c.spec.path_prefix = "/a/b";
        if (oauth) {
            c.spec.auth = AuthScheme::OAuth2ClientCredentials;
            c.spec.oauth.token_host = "login.example.com";
            c.spec.oauth.token_port = 443;
            c.spec.oauth.token_path = "/oauth/token";
            c.spec.oauth.client_auth = OAuthClientAuth::Basic;
        } else {
            c.spec.auth = AuthScheme::BearerStatic;
        }
        c.spec.allowed = {{"example_api", "create_record"},
                          {"example_api", "create_plain"},
                          {"example_api", "create_none"}};
        backend.conn = c;
        SenderDeps deps{backend,
                        catalogue,
                        transport,
                        authority,
                        [this](const SubmitAuditRow& row) {
                            log.push_back("audit:" + row.action);
                            rows.push_back(row);
                            return row.action != fail_action;
                        },
                        [] {
                            return std::optional<LeaderFence>{LeaderFence{"leader", 77}};
                        },
                        [] { return true; },
                        [] { return false; },
                        [this] { return clock; },
                        [this](const PreparedRequest& request) {
                            // secure_zero zeroes the bytes and then clears the string, so the size
                            // is 0 and the zeroed bytes are read within the capacity ("Bearer "
                            // and the token).
                            constexpr std::size_t kHeld = 7 + kTokenLength;
                            for (const auto& [name, value] : request.headers) {
                                if (name != "Authorization")
                                    continue;
                                wiped_values.push_back(value.empty() && value.capacity() >= kHeld
                                                           ? std::string(value.data(), kHeld)
                                                           : std::string{"not wiped"});
                            }
                        },
                        &metrics,
                        JitterFn{[](std::int64_t ceiling) {
                            return ceiling;
                        }},
                        0ms,
                        1};
        deps.client_identities = identities;
        sender = std::make_unique<OutboundSender>(std::move(deps));
        sender->seed_metrics();
    }

    RequestRecord record(const char* definition = "create_record") const {
        const auto* def = catalogue.find("example_api", definition);
        const auto* pack = catalogue.find_pack("example_api");
        RequestRecord r;
        r.id = kId;
        r.connection_id = 7;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest_hex = to_hex(pack->digest());
        r.definition_id = definition;
        r.submitter = "alice";
        r.generation = 1;
        r.attempt_no = 1;
        r.attempt_token = kAttemptToken;
        r.expires_at_ms = 4'102'444'800'000; // year 2100
        r.state = S::Sending;
        r.variables = *canonical_variable_bytes(*def, {{"title", kTitle}});
        return r;
    }

    void queue(std::size_t count, const char* definition = "create_record") {
        for (std::size_t i = 0; i < count; ++i)
            backend.queue.push_back(record(definition));
    }

    std::size_t tick() { return sender->tick(); }

    std::size_t index(const std::string& what) const {
        return static_cast<std::size_t>(std::ranges::find(log, what) - log.begin());
    }
    bool logged(const std::string& what) const { return std::ranges::find(log, what) != log.end(); }

    double counter(const char* name, const char* key, const char* label) {
        return metrics.counter(name, {{key, label}}).value();
    }

    std::vector<std::string> release_reasons() const {
        std::vector<std::string> out;
        for (const auto& r : backend.releases)
            out.push_back(r.reason);
        return out;
    }

    /// The `Authorization` header of resource request `n`.
    std::string resource_auth(std::size_t n) const {
        for (const auto& [name, value] : transport.resource_requests.at(n).headers) {
            if (name == "Authorization")
                return value;
        }
        return {};
    }
};

std::size_t fetch_rows(const Rig& rig) {
    return static_cast<std::size_t>(std::ranges::count_if(rig.rows, [](const SubmitAuditRow& row) {
        return row.action == "outbound.request.token_fetch";
    }));
}

bool all_zero(const std::string& v) {
    return !v.empty() && std::ranges::all_of(v, [](char c) { return c == '\0'; });
}

} // namespace

TEST_CASE("sender token: the token is acquired before the intent and sent as a bearer header, then "
          "wiped",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(1);
    CHECK(rig.tick() == 1);
    // clang-format off
    const std::vector<std::string> expected{
        "expire",
        "reclaim",
        "claim",
        "open_credential",
        "send:token",
        "audit:outbound.request.token_fetch",
        "audit:outbound.request.send_intent",
        "intent",
        "send:resource",
        "settle",
        "audit:outbound.request.outcome",
        "mark",
        "claim"};
    // clang-format on
    CHECK(rig.log == expected);
    REQUIRE(rig.transport.token_requests.size() == 1);
    CHECK(rig.transport.token_requests[0].method == "POST");
    CHECK(rig.transport.token_requests[0].url.starts_with(
        "https://login.example.com:443/oauth/token"));
    REQUIRE(rig.transport.resource_requests.size() == 1);
    CHECK(rig.transport.resource_requests[0].url.starts_with(
        "https://records.example.com:443/a/b/api/records"));
    CHECK(rig.resource_auth(0) == bearer(1));
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::Delivered);
    // the injected header is zeroed before anything else runs
    REQUIRE(rig.wiped_values.size() == 1);
    CHECK(all_zero(rig.wiped_values[0]));
}

TEST_CASE("sender token: the client credentials never reach the resource",
          "[outbound_sender][outbound_sender_token][security]") {
    Rig rig;
    rig.queue(1);
    rig.tick();
    REQUIRE(rig.transport.resource_requests.size() == 1);
    const auto& request = rig.transport.resource_requests[0];
    std::string all = request.url + "|" + request.body;
    for (const auto& [name, value] : request.headers)
        all += "|" + name + ":" + value;
    for (const auto* secret : {kClientId, kClientSecret})
        for (const auto& needle : spellings_of(secret))
            CHECK(all.find(needle) == std::string::npos);
}

TEST_CASE("sender token: a cached token is reused without opening the credential; a new revision "
          "fetches again",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(2);
    CHECK(rig.tick() == 2);
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.backend.credential_opens == 1);
    CHECK(rig.resource_auth(0) == bearer(1));
    CHECK(rig.resource_auth(1) == bearer(1));
    // every update moves the revision: the next send asks the token endpoint again
    rig.backend.conn->revision = 5;
    rig.queue(1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.token_calls == 2);
    CHECK(rig.backend.credential_opens == 2);
    CHECK(rig.resource_auth(2) == bearer(2));
}

TEST_CASE("sender token: a token near its end is replaced",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(1);
    rig.tick();
    rig.clock += 29min; // the fake endpoint grants 30 minutes; the token is replaced before its end
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 2);
    CHECK(rig.resource_auth(1) == bearer(2));
}

TEST_CASE("sender token: a successful call writes one audit row, a cache hit none",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(2);
    rig.tick();
    REQUIRE(rig.transport.token_calls == 1);
    CHECK(fetch_rows(rig) == 1);
    REQUIRE(rig.rows.size() >= 1);
    CHECK(rig.rows[0].action == "outbound.request.token_fetch");
    CHECK(rig.rows[0].result == "ok");
    CHECK(rig.rows[0].detail == "connection=7 result=ok status_class=2xx");
    CHECK(rig.rows[0].principal == "system:outbound-sender");
    CHECK(rig.rows[0].target_id == kId);
    // a success is written every time: a second token is a second row
    rig.clock += 29min;
    rig.queue(1);
    rig.tick();
    CHECK(fetch_rows(rig) == 2);
}

TEST_CASE("sender token: the rows of a failing endpoint are written once per window, and a failed "
          "audit write blocks nothing",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.transport.token_status = 500;
    rig.queue(1);
    rig.tick();
    rig.clock += 2min; // past the token source's wait: it asks the endpoint again
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 2);
    CHECK(fetch_rows(rig) == 1);
    CHECK(rig.counter(kRefused, "reason", "token_unavailable") == 2);

    Rig no_audit;
    no_audit.fail_action = "outbound.request.token_fetch";
    no_audit.queue(1);
    no_audit.tick();
    CHECK(no_audit.transport.resource_sends == 1); // the send went ahead
    REQUIRE(no_audit.backend.settles.size() == 1);
    CHECK(no_audit.backend.settles[0].to == S::Delivered);
}

TEST_CASE("sender token: a destination edited under an unchanged revision is not served from the "
          "cache",
          "[outbound_sender][outbound_sender_token][security]") {
    Rig rig;
    rig.queue(1);
    rig.tick();
    REQUIRE(rig.transport.token_calls == 1);
    // A row changed directly in the database keeps its revision. The cached token must not be
    // used: the credential is opened again, and the store's own binding check refuses it.
    rig.backend.conn->spec.oauth.token_host = "login2.example.com";
    rig.backend.credential_error = ConnectionError::CredentialMismatch;
    rig.queue(1);
    rig.tick();
    CHECK(rig.backend.credential_opens == 2);
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.transport.resource_sends == 1);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "credential_mismatch");
    CHECK(rig.backend.releases[0].to == S::Dead);
}

TEST_CASE("sender token: a fault of the token endpoint holds the request before the intent",
          "[outbound_sender][outbound_sender_token]") {
    struct Case {
        const char* name;
        int status;
        const char* type;
        const char* raw_body;
        const char* reason;
        const char* fetch_result; ///< what the audit row of the call says
        const char* fetch_class;
    };
    // clang-format off
    const Case cases[] = {
        {"server error", 500, "Bearer", "", "token_unavailable", "unavailable", "5xx"},
        {"busy", 503, "Bearer", "", "token_unavailable", "unavailable", "5xx"},
        {"throttled", 429, "Bearer", "", "token_unavailable", "unavailable", "4xx"},
        {"unusable answer", 200, "Bearer", "not json", "token_unavailable", "invalid_response", "2xx"},
        {"not a bearer token", 200, "mac", "", "token_unavailable", "invalid_response", "2xx"},
        {"bad client", 401, "Bearer", "", "token_refused", "refused", "4xx"},
        {"forbidden", 403, "Bearer", "", "token_refused", "refused", "4xx"},
        {"bad request", 400, "Bearer", "", "token_refused", "refused", "4xx"},
    };
    // clang-format on
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        rig.transport.token_status = c.status;
        rig.transport.token_type = c.type;
        rig.transport.token_raw_body = c.raw_body;
        rig.queue(1);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.token_calls == 1);
        CHECK(rig.transport.resource_sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
        CHECK(rig.backend.settles.empty()); // no attempt row, nothing settled
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].to == S::RetryWait);
        CHECK(rig.backend.releases[0].reason == c.reason);
        CHECK(rig.backend.releases[0].delay == kHeldCheckDelay);
        CHECK(rig.counter(kRefused, "reason", c.reason) == 1);
        // the audit row of the call, then one held row for the connection and reason; no
        // send-intent row
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[0].action == "outbound.request.token_fetch");
        CHECK(rig.rows[0].result == c.fetch_result);
        CHECK(rig.rows[0].detail == std::string{"connection=7 result="} + c.fetch_result +
                                        " status_class=" + c.fetch_class);
        CHECK(rig.rows[1].action == "outbound.request.authorization_revoked");
        CHECK(rig.rows[1].detail.find(std::string{"reason="} + c.reason) != std::string::npos);
    }
}

TEST_CASE("sender token: a queue behind a failing token endpoint makes one call and is given back "
          "unsent",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.transport.token_status = 500;
    rig.queue(5);
    CHECK(rig.tick() == 5);
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.transport.resource_sends == 0);
    // The first request names the fault; the connection is held in the pacer for the token
    // source's wait, so the other four are given back unsent without a token call.
    CHECK(rig.release_reasons() ==
          std::vector<std::string>{"token_unavailable", "paced", "paced", "paced", "paced"});
    CHECK(rig.counter(kRefused, "reason", "token_unavailable") == 1);
    CHECK(rig.metrics.counter("yuzu_server_outbound_paced_total").value() == 4);
    CHECK(rig.backend.settles.empty());
    // one row for the one call, one held row: the other requests wrote none
    CHECK(rig.rows.size() == 2);
}

TEST_CASE("sender token: a refused client holds the connection for the credential hold",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.transport.token_status = 401;
    rig.queue(2);
    rig.tick();
    CHECK(rig.release_reasons() == std::vector<std::string>{"token_refused", "paced"});
    rig.clock += kAuthHold - 1min; // still held: nothing is asked
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.backend.releases.back().reason == "paced");
    rig.clock += 2min; // past the hold: the endpoint is asked again
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 2);
    CHECK(rig.backend.releases.back().reason == "token_refused");
    CHECK(rig.transport.resource_sends == 0);
}

TEST_CASE("sender token: a client credential that cannot be opened keeps the credential refusals",
          "[outbound_sender][outbound_sender_token]") {
    SECTION("unavailable is a hold") {
        Rig rig;
        rig.backend.credential_error = ConnectionError::CredentialUnavailable;
        rig.queue(2);
        rig.tick();
        CHECK(rig.release_reasons() ==
              std::vector<std::string>{"credential_unavailable", "credential_unavailable"});
        CHECK(rig.backend.releases[0].to == S::RetryWait);
        CHECK(rig.transport.token_calls == 0);
    }
    SECTION("missing ends the request dead") {
        Rig rig;
        rig.backend.credential_error = ConnectionError::CredentialMissing;
        rig.queue(1);
        rig.tick();
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].reason == "credential_missing");
        CHECK(rig.backend.releases[0].to == S::Dead);
        CHECK(rig.transport.token_calls == 0);
    }
}

TEST_CASE("sender token: an exception from the token call holds the request before the intent",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.transport.token_throws = true;
    rig.queue(1);
    CHECK(rig.tick() == 1);
    CHECK_FALSE(rig.logged("intent"));
    CHECK(rig.transport.resource_sends == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "internal_error");
    CHECK(rig.backend.settles.empty());
}

TEST_CASE("sender token: a connection that is not OAuth never asks the token endpoint",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig{false};
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 0);
    CHECK(rig.backend.credential_opens == 1);
    CHECK(rig.resource_auth(0) == std::string{"Bearer "} + kClientSecret);
}

TEST_CASE("sender token: a removed connection drops its cached token",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(1);
    rig.tick();
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_tokens_cached 1") !=
          std::string::npos);
    rig.backend.conn = std::unexpected(ConnectionError::NotFound);
    rig.queue(1);
    rig.tick();
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "connection_removed");
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_tokens_cached 0") !=
          std::string::npos);
}

TEST_CASE("sender token: a 401 the pack declares, on a token that was accepted before, retries "
          "after one second with a new token",
          "[outbound_sender][outbound_sender_token]") {
    // a definition of each guarantee class that has a declared 401 rule
    for (const char* definition : {"create_record", "create_none"}) {
        INFO(definition);
        Rig rig;
        rig.queue(1, definition);                     // accepted: the token is proven
        rig.queue(1, definition);                     // answered 401 with the cached token
        rig.queue(1, definition);                     // the retry
        rig.transport.resource_statuses = {201, 401}; // then 201
        CHECK(rig.tick() == 3);
        REQUIRE(rig.backend.settles.size() == 3);
        CHECK(rig.backend.settles[0].to == S::Delivered);
        CHECK(rig.backend.settles[1].to == S::RetryWait);
        CHECK(rig.backend.settles[1].reason == "auth_failed");
        CHECK(rig.backend.settles[1].delay == 1s);
        CHECK(rig.backend.settles[2].to == S::Delivered);
        // the connection is not held: the next claim of the same pass was sent at once, with a new
        // token fetched for it
        CHECK(rig.transport.resource_sends == 3);
        CHECK(rig.transport.token_calls == 2);
        CHECK(rig.resource_auth(0) == bearer(1));
        CHECK(rig.resource_auth(1) == bearer(1));
        CHECK(rig.resource_auth(2) == bearer(2));
        CHECK(rig.counter(kRejections, "action", "refresh") == 1);
        CHECK(rig.counter(kRejections, "action", "hold") == 0);
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "auth_failed") == 1);
    }
}

TEST_CASE("sender token: a 401 on a token never accepted keeps the full hold and drops the token",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(2);
    rig.transport.resource_statuses = {401};
    rig.tick();
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::RetryWait);
    CHECK(rig.backend.settles[0].reason == "auth_failed");
    CHECK(rig.backend.settles[0].delay == kAuthHold);
    // the connection is held: the second request was given back unsent
    CHECK(rig.release_reasons() == std::vector<std::string>{"paced"});
    CHECK(rig.counter(kRejections, "action", "hold") == 1);
    CHECK(rig.counter(kRejections, "action", "refresh") == 0);
    // after the hold the token is fetched again, because the refused one was dropped
    rig.clock += kAuthHold + 1min;
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 2);
    CHECK(rig.resource_auth(1) == bearer(2));
}

TEST_CASE("sender token: a 401 no pack rule decided keeps the full hold and leaves the token",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(1);                 // accepted: the token is proven
    rig.queue(1, "create_plain"); // 401, and the definition has no rule for it
    rig.transport.resource_statuses = {201, 401};
    rig.tick();
    REQUIRE(rig.backend.settles.size() == 2);
    CHECK(rig.backend.settles[1].to == S::RetryWait);
    CHECK(rig.backend.settles[1].reason == "auth_failed");
    CHECK(rig.backend.settles[1].delay == kAuthHold);
    CHECK(rig.counter(kRejections, "action", "refresh") == 0);
    CHECK(rig.counter(kRejections, "action", "hold") == 0);
    rig.clock += kAuthHold + 1min;
    rig.queue(1);
    rig.tick();
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.resource_auth(2) == bearer(1));
}

TEST_CASE("sender token: a vendor error after an accepted token does not drop the token",
          "[outbound_sender][outbound_sender_token]") {
    Rig rig;
    rig.queue(3);
    rig.transport.resource_statuses = {201, 503, 201};
    rig.tick();
    REQUIRE(rig.backend.settles.size() == 3);
    CHECK(rig.backend.settles[1].reason != "auth_failed");
    CHECK(rig.transport.token_calls == 1);
    CHECK(rig.resource_auth(2) == bearer(1));
    CHECK(rig.counter(kRejections, "action", "refresh") == 0);
    CHECK(rig.counter(kRejections, "action", "hold") == 0);
}

TEST_CASE("sender token: the two token refusals are holds with fixed names, seeded at zero",
          "[outbound_sender][outbound_sender_token]") {
    CHECK(send_refusal_name(SendRefusal::TokenUnavailable) == "token_unavailable");
    CHECK(send_refusal_name(SendRefusal::TokenRefused) == "token_refused");
    CHECK(send_refusal_is_hold(SendRefusal::TokenUnavailable));
    CHECK(send_refusal_is_hold(SendRefusal::TokenRefused));
    Rig rig;
    const std::string text = rig.metrics.serialize();
    for (const char* reason : {"token_unavailable", "token_refused"})
        CHECK(text.find(std::string{kRefused} + "{reason=\"" + reason + "\"} 0") !=
              std::string::npos);
    // the token source's own series are seeded with the sender's
    for (const char* series : {"yuzu_server_outbound_token_fetches_total{result=\"ok\"} 0",
                               "yuzu_server_outbound_token_cache_total{result=\"hit\"} 0",
                               "yuzu_server_outbound_token_rejections_total{action=\"refresh\"} 0",
                               "yuzu_server_outbound_tokens_cached 0"})
        CHECK(text.find(series) != std::string::npos);
}

TEST_CASE("sender token[security]: no client credential or access token reaches an audit row, a "
          "log line, a metric or a settle record",
          "[outbound_sender][outbound_sender_token][security]") {
    LogCapture capture;
    std::string everything;
    const auto collect = [&](Rig& rig) {
        for (const auto& row : rig.rows)
            everything += row.principal + "|" + row.correlation_id + "|" + row.action + "|" +
                          row.result + "|" + row.target_id + "|" + row.detail + "\n";
        for (const auto& s : rig.backend.settles)
            everything += s.result + "|" + s.reason + "\n";
        for (const auto& r : rig.backend.releases)
            everything += r.reason + "\n";
        everything += rig.metrics.serialize();
    };
    {
        // a full run: accepted, refused and retried with a new token
        Rig rig;
        rig.queue(3);
        rig.transport.resource_statuses = {201, 401, 201};
        rig.tick();
        collect(rig);
    }
    {
        // a token endpoint that answers with the credentials and the vendor's text in its error
        Rig rig;
        rig.transport.token_status = 400;
        rig.transport.token_error_body = std::string{R"({"error":"invalid_client",)"} +
                                         R"("error_description":")" + kClientId + " " +
                                         kClientSecret + " " + kVendorText + "\"}";
        rig.queue(2);
        rig.tick();
        collect(rig);
    }
    {
        // a token endpoint that is down
        Rig rig;
        rig.transport.token_status = 503;
        rig.transport.token_error_body = std::string{"down "} + kClientSecret + " " + kVendorText;
        rig.queue(2);
        rig.tick();
        collect(rig);
    }
    everything += capture.text();
    CHECK_FALSE(everything.empty());
    std::vector<std::string> needles;
    for (const auto& value :
         {std::string{kClientId}, std::string{kClientSecret}, token_text(1), token_text(2)})
        for (const auto& n : spellings_of(value))
            needles.push_back(n);
    for (const auto& n : spellings_of(std::string{kClientId} + ":" + kClientSecret))
        needles.push_back(n);
    needles.emplace_back(kVendorText);
    for (const auto& needle : needles) {
        INFO(needle);
        CHECK(everything.find(needle) == std::string::npos);
    }
}

// --- the TLS trust settings of the connection ---------------------------------------------------

namespace {

/// A throwaway root certificate authority, used only to give the settings a bundle that parses.
constexpr const char* kTlsTestRoot =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBlDCCATmgAwIBAgIUf4uFJee9dWPuhk8bZVQWq5OZ+howCgYIKoZIzj0EAwIw\n"
    "FjEUMBIGA1UEAwwLVGVzdCBSb290IEQwIBcNMjYxMjMwMTYzMDA3WhgPMjEyNjEy\n"
    "MDYxNjMwMDdaMBYxFDASBgNVBAMMC1Rlc3QgUm9vdCBEMFkwEwYHKoZIzj0CAQYI\n"
    "KoZIzj0DAQcDQgAEAYA0EHODmoLP5CGaOTlWFyq3j62+FINABFsiBWYws2FDzcI9\n"
    "DRW0W4ZwRnvtDNRsFff0XpQKNySGzSesafvYoqNjMGEwHQYDVR0OBBYEFJ2dnjho\n"
    "3VoB7ChHBPXEp9ZaFQByMB8GA1UdIwQYMBaAFJ2dnjho3VoB7ChHBPXEp9ZaFQBy\n"
    "MA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0kA\n"
    "MEYCIQCY0cuVTsD3BRlWs4sAQmmcRiKpetCBWwsWQy7rhg3C5QIhANnTkbXsVXmZ\n"
    "aQ+CptxgnIBFP4A/Rabq57BqVcRAZmMq\n"
    "-----END CERTIFICATE-----\n";

/// Settings with a CA bundle, two pins and the given floor.
TlsSettings trust_settings(TlsFloor floor = TlsFloor::Tls13) {
    const auto ca = canonical_ca_bundle(kTlsTestRoot);
    REQUIRE(ca.has_value());
    TlsSettings settings;
    settings.ca_pem = *ca;
    settings.spki_pins = {std::string(43, 'A') + "=",
                          "jEi7U4li8aavfAlW4ksvcCxZ7lywns1Vmmm6oKtjtHo="};
    settings.min_version = floor;
    return settings;
}

TlsSettings floor_only() {
    TlsSettings settings;
    settings.min_version = TlsFloor::Tls13;
    return settings;
}

} // namespace

TEST_CASE("sender token tls: the resource gets every setting, the token endpoint of another host "
          "only the floor",
          "[outbound_sender][outbound_sender_token][outbound_tls]") {
    Rig rig;
    rig.backend.conn->spec.tls = trust_settings();
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_requests.size() == 1);
    REQUIRE(rig.transport.resource_requests.size() == 1);
    CHECK(rig.transport.resource_requests[0].tls == std::optional<TlsSettings>{trust_settings()});
    CHECK(rig.transport.token_requests[0].tls == std::optional<TlsSettings>{floor_only()});
}

TEST_CASE("sender token tls: a token endpoint on another port gets only the floor, on the "
          "connection's own host and port every setting",
          "[outbound_sender][outbound_sender_token][outbound_tls]") {
    SECTION("the same host, another port") {
        Rig rig;
        rig.backend.conn->spec.host = "login.example.com";
        rig.backend.conn->spec.tls = trust_settings();
        rig.backend.conn->spec.oauth.token_host = "login.example.com";
        rig.backend.conn->spec.oauth.token_port = 8443;
        rig.queue(1);
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.token_requests.size() == 1);
        CHECK(rig.transport.token_requests[0].tls == std::optional<TlsSettings>{floor_only()});
        REQUIRE(rig.transport.resource_requests.size() == 1);
        CHECK(rig.transport.resource_requests[0].tls ==
              std::optional<TlsSettings>{trust_settings()});
    }
    SECTION("the same host and port") {
        Rig rig;
        rig.backend.conn->spec.host = "login.example.com";
        rig.backend.conn->spec.tls = trust_settings();
        rig.queue(1);
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.token_requests.size() == 1);
        CHECK(rig.transport.token_requests[0].tls == std::optional<TlsSettings>{trust_settings()});
        REQUIRE(rig.transport.resource_requests.size() == 1);
        CHECK(rig.transport.resource_requests[0].tls ==
              std::optional<TlsSettings>{trust_settings()});
    }
}

TEST_CASE("sender token tls: with the floor at its default another host's token request has none",
          "[outbound_sender][outbound_sender_token][outbound_tls]") {
    Rig rig;
    rig.backend.conn->spec.tls = trust_settings(TlsFloor::Tls12);
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_requests.size() == 1);
    CHECK_FALSE(rig.transport.token_requests[0].tls.has_value());
    REQUIRE(rig.transport.resource_requests.size() == 1);
    CHECK(rig.transport.resource_requests[0].tls ==
          std::optional<TlsSettings>{trust_settings(TlsFloor::Tls12)});
}

TEST_CASE("sender token tls: a connection with no settings sends none to either endpoint",
          "[outbound_sender][outbound_sender_token][outbound_tls]") {
    Rig rig;
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_requests.size() == 1);
    REQUIRE(rig.transport.resource_requests.size() == 1);
    CHECK_FALSE(rig.transport.token_requests[0].tls.has_value());
    CHECK_FALSE(rig.transport.resource_requests[0].tls.has_value());
}

TEST_CASE("sender token tls: a settings change under an unchanged revision fetches a new token",
          "[outbound_sender][outbound_sender_token][outbound_tls]") {
    Rig rig;
    rig.backend.conn->spec.tls = trust_settings(TlsFloor::Tls12);
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_calls == 1);
    // The same settings: the cached token is used.
    rig.queue(1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.token_calls == 1);
    // A row whose settings were changed without a new revision.
    rig.backend.conn->spec.tls->spki_pins.pop_back();
    rig.queue(1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.token_calls == 2);
    // The floor alone also drops the token, and reaches the new token request.
    rig.backend.conn->spec.tls->min_version = TlsFloor::Tls13;
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_calls == 3);
    CHECK(rig.transport.token_requests[2].tls == std::optional<TlsSettings>{floor_only()});
    REQUIRE(rig.transport.resource_requests.size() == 4);
    REQUIRE(rig.transport.resource_requests[3].tls.has_value());
    CHECK(rig.transport.resource_requests[3].tls->min_version == TlsFloor::Tls13);
}

// --- the client certificate of the connection ---------------------------------------------------

namespace {

constexpr const char* kFetches = "yuzu_server_outbound_token_fetches_total";

using yuzu::test::CountingIdentitySource;

/// A connection whose resource and token endpoint are one host and port, with the fixture's
/// client certificate and the given floor.
void own_token_host(Rig& rig, const yuzu::test::ClientIdentityFixture& ids,
                    TlsFloor floor = TlsFloor::Tls12) {
    rig.backend.conn->spec.host = "login.example.com";
    TlsSettings settings = ids.settings();
    settings.min_version = floor;
    rig.backend.conn->spec.tls = settings;
}

} // namespace

TEST_CASE("sender token client key: a token call to the connection's own host and port carries "
          "the identity, as does the resource call",
          "[outbound_sender][outbound_sender_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    yuzu::test::CountingIdentitySource source{ids.source()};
    Rig rig{true, &source};
    own_token_host(rig, ids);
    rig.queue(1);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.token_requests.size() == 1);
    REQUIRE(rig.transport.resource_requests.size() == 1);
    CHECK(rig.transport.token_requests[0].client_identity != nullptr);
    CHECK(rig.transport.resource_requests[0].client_identity != nullptr);
    CHECK(rig.transport.token_requests[0].tls ==
          std::optional<TlsSettings>{rig.backend.conn->spec.tls});
    // One read for the token call and one for the send: the key is never kept between them.
    CHECK(source.loads() == 2);
}

TEST_CASE("sender token client key: a token call to another host or port reads no key and "
          "carries none",
          "[outbound_sender][outbound_sender_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    for (const bool other_port : {false, true}) {
        INFO((other_port ? "the same host, another port" : "another host"));
        CountingIdentitySource source{ids.source()};
        Rig rig{true, &source};
        own_token_host(rig, ids, TlsFloor::Tls13);
        if (other_port)
            rig.backend.conn->spec.oauth.token_port = 8443;
        else
            rig.backend.conn->spec.host = "records.example.com";
        rig.queue(1);
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.token_requests.size() == 1);
        REQUIRE(rig.transport.resource_requests.size() == 1);
        CHECK(rig.transport.token_requests[0].client_identity == nullptr);
        CHECK(rig.transport.token_requests[0].tls == std::optional<TlsSettings>{floor_only()});
        CHECK(rig.transport.resource_requests[0].client_identity != nullptr);
        // The only read is the resource's.
        REQUIRE(source.loads() == 1);
        CHECK(source.asked()[0] == *rig.backend.conn->spec.tls);
    }
}

TEST_CASE("sender token client key: a fault reading the key for the token call holds the request "
          "with its own reason, no call, no fetch row and no pacer wait",
          "[outbound_sender][outbound_sender_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    struct Fault {
        const char* name;
        const char* reason;
        std::function<void(yuzu::test::ClientIdentityFixture&)> make;
        std::function<void(yuzu::test::ClientIdentityFixture&)> fix;
    };
    const std::vector<Fault> faults{
        {"missing", "client_key_unavailable",
         [](yuzu::test::ClientIdentityFixture& f) { f.remove_key(); },
         [](yuzu::test::ClientIdentityFixture& f) { f.write_key(); }},
        {"expired", "client_certificate_expired",
         [](yuzu::test::ClientIdentityFixture& f) { f.expire(); },
         [](yuzu::test::ClientIdentityFixture& f) { f.unexpire(); }},
    };
    for (const auto& fault : faults) {
        INFO(fault.name);
        yuzu::test::ClientIdentityFixture ids;
        CountingIdentitySource source{ids.source()};
        Rig rig{true, &source};
        own_token_host(rig, ids);
        fault.make(ids);
        rig.queue(3);
        CHECK(rig.tick() == 3);
        CHECK(rig.transport.token_calls == 0);
        CHECK(rig.transport.resource_sends == 0);
        CHECK(fetch_rows(rig) == 0);
        for (const char* result : {"ok", "refused", "unavailable", "invalid_response"})
            CHECK(rig.counter(kFetches, "result", result) == 0.0);
        CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
        CHECK(rig.backend.settles.empty());
        // Every request names the fault itself: nothing is paced or remembered.
        CHECK(rig.release_reasons() == std::vector<std::string>(3, fault.reason));
        CHECK(rig.counter(kRefused, "reason", fault.reason) == 3.0);
        CHECK(rig.metrics.counter("yuzu_server_outbound_paced_total").value() == 0.0);
        for (const auto& row : rig.rows)
            CHECK(row.action == "outbound.request.authorization_revoked");
        for (const auto& secret : ids.secrets())
            CHECK(rig.metrics.serialize().find(secret) == std::string::npos);

        // Fixed: the very next request fetches a token and sends.
        fault.fix(ids);
        rig.queue(1);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.token_calls == 1);
        CHECK(rig.transport.resource_sends == 1);
        REQUIRE(rig.transport.token_requests.size() == 1);
        CHECK(rig.transport.token_requests[0].client_identity != nullptr);
    }
}

TEST_CASE("sender token client key: with no source a token call that names a certificate is "
          "held",
          "[outbound_sender][outbound_sender_token][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    yuzu::test::ClientIdentityFixture ids;
    Rig rig; // no identity source
    own_token_host(rig, ids);
    rig.queue(1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.token_calls == 0);
    CHECK(rig.transport.resource_sends == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "client_key_unavailable");
    CHECK(fetch_rows(rig) == 0);
}
