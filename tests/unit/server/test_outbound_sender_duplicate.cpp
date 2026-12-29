/**
 * test_outbound_sender_duplicate.cpp -- the sender's duplicate look (outbound_sender.hpp, "THE
 * DUPLICATE LOOK") over a fake store, a fake transport, a fake audit sink and a fake submitter
 * authority. No Postgres. What a look reads (one GET per generation, each with its own wire key),
 * how the rows of all generations add up, the budget (one vendor read per interval, a look only on
 * a pass that attempted nothing, the pass limits), what every exit before and after the read does,
 * and that a look never writes to a request.
 */
#include "outbound_sender.hpp"

#include "outbound_credential_injection.hpp"
#include "outbound_pack.hpp"
#include "outbound_render.hpp"

#include <catch2/catch_test_macros.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Err = RequestError;
using S = RequestState;

namespace {

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";
constexpr const char* kIdB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
constexpr const char* kSecret = "SECRET-TOKEN-VALUE";
constexpr const char* kAction = "outbound.request.duplicate_check";
constexpr const char* kChecks = "yuzu_server_outbound_duplicate_checks_total";
constexpr const char* kRefused = "yuzu_server_outbound_authorization_refused_total";
constexpr const char* kCircuitSignals = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kCircuitDeferred = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kPaced = "yuzu_server_outbound_paced_total";
constexpr const char* kStale = "yuzu_server_outbound_stale_settlements_total";
constexpr std::int64_t kYear2100Ms = 4'102'444'800'000;

/// A pack with one class C mutation and the read that finds its record by the wire key. `throttle`
/// is empty or a `"throttle": {...},` member for a pack that declares its budget headers.
std::string pack_json(const std::string& name, const std::string& throttle = "") {
    return std::string{R"json({"pack_format": 1, "registry_version": )json"} +
           std::to_string(kOutboundRegistryVersion) + R"json(, "name": ")json" + name +
           R"json(", "version": 1,)json" + throttle + R"json(
  "definitions": [
   {"id": "create_record", "effect": "mutation", "method": "post",
    "path_segments": ["api", "records"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "ref": {"$wire_key": true}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_record",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["api", "records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}},
              {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref"}}]
})json";
}

constexpr const char* kThrottle =
    R"json("throttle": {"limit": "X-RateLimit-Limit", "remaining": "X-RateLimit-Remaining",
               "reset": {"header": "X-RateLimit-Reset", "form": "epoch_seconds"},
               "scope": "group"},)json";

DefinitionCatalogue make_catalogue() {
    std::vector<Pack> packs;
    for (const std::string& text : {pack_json("dup_api"), pack_json("dup_budget_api", kThrottle)}) {
        auto pack = parse_pack(text);
        if (!pack)
            throw std::runtime_error("fixture pack refused at " + pack.error().where);
        packs.push_back(std::move(*pack));
    }
    return DefinitionCatalogue{std::move(packs)};
}

std::string key_of(const char* id, std::int32_t generation) {
    return *derive_wire_key(id, generation);
}

/// `{"result":[...]}` with the given elements.
std::string rows_of(const std::vector<std::string>& elements) {
    std::string out = "{\"result\":[";
    for (std::size_t i = 0; i < elements.size(); ++i)
        out += (i ? "," : "") + elements[i];
    return out + "]}";
}

std::string element(const std::string& key) {
    return "{\"ref\":\"" + key + "\"}";
}

SendResult definite(int status, const std::string& body) {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = body;
    return r;
}

SendResult lost_response() {
    SendResult r;
    r.core.outcome = SendOutcome::Ambiguous;
    r.core.reason = OutcomeReason::DeadlineExceeded;
    return r;
}

SendResult not_sent_result() {
    SendResult r;
    r.core.outcome = SendOutcome::NotSent;
    r.core.reason = OutcomeReason::DestinationUnresolved;
    return r;
}

SendResult cut_200() {
    SendResult r;
    r.core.outcome = SendOutcome::EffectAssumed;
    r.core.reason = OutcomeReason::SuccessTruncated;
    r.core.status = 200;
    r.core.response_body = R"({"result":[{"ref":")";
    return r;
}

std::string header_value(const PreparedRequest& request, std::string_view name) {
    for (const auto& [n, v] : request.headers) {
        if (n == name)
            return v;
    }
    return {};
}

std::string id_n(int n) {
    const std::string digits = std::to_string(n);
    return "00000000-0000-4000-8000-" + std::string(12 - digits.size(), '0') + digits;
}

const char* kind_name(DuplicateStep::Kind k) {
    switch (k) {
    case DuplicateStep::Kind::Defer:
        return "defer";
    case DuplicateStep::Kind::Advance:
        return "advance";
    case DuplicateStep::Kind::Finish:
        return "finish";
    }
    return "?";
}

/// The store, as far as the sender sees it. The look queue behaves as the store's does: a deferred
/// look is not found again at once (unless `hide_on_defer` is off), an advanced one is read at its
/// next generation, a finished one is gone. Every call that could change a request is logged in
/// `writes`: a look must leave it empty.
class LookBackend final : public SenderBackend {
public:
    struct Entry {
        DuplicateLook look;
        bool hidden = false;
    };
    std::vector<std::string>* log = nullptr;
    std::vector<Entry> looks;
    bool honour_exclusion = true;
    bool hide_on_defer = true;
    std::optional<Err> look_error;
    std::optional<Err> step_error;
    bool step_result = true;
    std::vector<std::pair<std::string, DuplicateStep>> steps;
    std::vector<std::vector<std::int64_t>> excluded_seen;
    std::vector<std::string> writes;
    std::optional<RequestRecord> claimable; ///< handed out once by claim_next
    std::expected<Connection, ConnectionError> conn;
    std::optional<ConnectionError> credential_error;
    bool credential_throws = false;
    bool oauth = false;
    std::string secret = kSecret;
    int connection_reads = 0;
    int credential_opens = 0;

    void note(const std::string& what) const {
        if (log)
            log->push_back(what);
    }
    [[nodiscard]] int count_log(const std::string& what) const {
        return log ? static_cast<int>(std::ranges::count(*log, what)) : 0;
    }

    bool open() const override { return true; }
    RequestResult<std::vector<std::string>> expire_due(std::size_t) override {
        return std::vector<std::string>{};
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t, const LeaderFence&) override {
        return ReclaimCounts{};
    }
    RequestResult<std::optional<RequestRecord>> claim_next(const LeaderFence&, std::chrono::seconds,
                                                           std::span<const std::int64_t>) override {
        note("claim");
        if (!claimable)
            return std::optional<RequestRecord>{};
        auto r = std::move(*claimable);
        claimable.reset();
        return std::optional<RequestRecord>{std::move(r)};
    }
    RequestResult<bool> record_send_intent(std::string_view, std::string_view, const LeaderFence&,
                                           std::optional<std::chrono::seconds>) override {
        writes.emplace_back("intent");
        return true;
    }
    RequestResult<bool> settle(std::string_view, std::string_view, const SettleSpec&,
                               const LeaderFence&) override {
        writes.emplace_back("settle");
        return true;
    }
    RequestResult<bool> release_unsent(std::string_view, std::string_view, const ReleaseSpec&,
                                       const LeaderFence&) override {
        writes.emplace_back("release");
        return true;
    }
    RequestResult<bool> record_late_result(std::string_view, std::string_view,
                                           std::string_view) override {
        writes.emplace_back("late");
        return true;
    }
    RequestResult<bool> mark_audit_written(std::string_view, std::int32_t,
                                           std::string_view) override {
        writes.emplace_back("mark");
        return true;
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t, const LeaderFence&) override {
        return std::size_t{0};
    }
    RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence&, std::span<const std::int64_t> excluded) override {
        note("next_look");
        excluded_seen.emplace_back(excluded.begin(), excluded.end());
        if (look_error)
            return std::unexpected(*look_error);
        for (const auto& e : looks) {
            if (e.hidden)
                continue;
            if (honour_exclusion && !e.look.overdue &&
                std::ranges::find(excluded, e.look.request.connection_id) != excluded.end())
                continue;
            return std::optional<DuplicateLook>{e.look};
        }
        return std::optional<DuplicateLook>{};
    }
    RequestResult<bool> record_duplicate_step(const LeaderFence&, std::string_view id,
                                              const DuplicateStep& step) override {
        note(std::string{"step:"} + kind_name(step.kind));
        steps.emplace_back(std::string{id}, step);
        if (step_error)
            return std::unexpected(*step_error);
        if (!step_result)
            return false;
        const auto it =
            std::ranges::find_if(looks, [&](const Entry& e) { return e.look.request.id == id; });
        if (it == looks.end())
            return false;
        switch (step.kind) {
        case DuplicateStep::Kind::Defer:
            if (hide_on_defer)
                it->hidden = true;
            break;
        case DuplicateStep::Kind::Advance:
            ++it->look.generation;
            it->look.rows = step.rows;
            break;
        case DuplicateStep::Kind::Finish:
            looks.erase(it);
            break;
        }
        return true;
    }
    RequestResult<std::int64_t> count_audit_owed() const override { return 0; }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override { return 0; }
    std::expected<Connection, ConnectionError> connection(std::int64_t) const override {
        ++const_cast<LookBackend*>(this)->connection_reads;
        return conn;
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection&) const override {
        auto* self = const_cast<LookBackend*>(this);
        ++self->credential_opens;
        if (credential_throws)
            throw std::runtime_error("credential store blew up");
        if (credential_error)
            return std::unexpected(*credential_error);
        if (oauth) {
            const std::string user = "client-id-abc";
            const std::string pass = "client-secret-xyz";
            yuzu::server::SecureBuffer buf(user.size() + pass.size());
            std::copy(user.begin(), user.end(), buf.data());
            std::copy(pass.begin(), pass.end(), buf.data() + user.size());
            return OpenedCredential{std::move(buf), 0, user.size(), user.size(), pass.size()};
        }
        const std::string text = secret;
        yuzu::server::SecureBuffer buf(text.size());
        std::copy(text.begin(), text.end(), buf.data());
        return OpenedCredential{std::move(buf), 0, 0, 0, text.size()};
    }
};

class FakeTransport final : public OutboundTransport {
public:
    std::vector<std::string>* log = nullptr;
    std::vector<PreparedRequest> seen; ///< every request to the resource
    std::function<SendResult(const PreparedRequest&)> script;
    bool throws = false;
    int sends = 0; ///< to the resource
    int token_calls = 0;
    int token_status = 200;
    SendResult send(const PreparedRequest& request, Deadline) override {
        if (request.url.find("://login") != std::string::npos) {
            ++token_calls;
            if (token_status != 200)
                return definite(token_status, "{}");
            auto r =
                definite(200, R"({"access_token":"ACCESS-TOKEN-VALUE-1","token_type":"Bearer",)"
                              R"("expires_in":1800})");
            r.core.response_headers = {{"Content-Type", "application/json"}};
            return r;
        }
        ++sends;
        if (log)
            log->push_back("send");
        seen.push_back(request);
        if (throws)
            throw std::runtime_error("transport blew up");
        return script(request);
    }
};

class FakeAuthority final : public SubmitterAuthority {
public:
    AuthorityVerdict verdict = AuthorityVerdict::Permitted;
    bool throws = false;
    AuthorityVerdict check(std::string_view) const override {
        if (throws)
            throw std::runtime_error("authority blew up");
        return verdict;
    }
};

struct Rig {
    std::vector<std::string> log;
    LookBackend backend;
    FakeTransport transport;
    FakeAuthority authority;
    DefinitionCatalogue catalogue = make_catalogue();
    yuzu::MetricsRegistry metrics;
    std::vector<SubmitAuditRow> rows;
    std::function<bool(const SubmitAuditRow&)> audit_gate; ///< empty: every row is stored
    std::function<void(const SubmitAuditRow&)> on_audit;
    std::optional<LeaderFence> fence = LeaderFence{"server_background_leader", 77};
    bool leader = true;
    std::atomic<bool> stop{false};
    std::chrono::steady_clock::time_point clock = std::chrono::steady_clock::now();
    std::map<std::string, int> vendor; ///< wire key -> rows the vendor lists under it
    std::shared_ptr<OutboundCircuitBreaker> circuit = std::make_shared<OutboundCircuitBreaker>();
    std::unique_ptr<OutboundSender> sender;

    explicit Rig(bool oauth = false) {
        backend.log = &log;
        transport.log = &log;
        backend.oauth = oauth;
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
        c.spec.allowed = {{"dup_api", "create_record"},
                          {"dup_api", "find_record"},
                          {"dup_budget_api", "create_record"},
                          {"dup_budget_api", "find_record"}};
        backend.conn = c;
        transport.script = [this](const PreparedRequest& request) {
            for (const auto& [key, n] : vendor) {
                if (request.url.find(key) == std::string::npos)
                    continue;
                std::vector<std::string> elements;
                for (int i = 0; i < n; ++i)
                    elements.push_back(element(key));
                return definite(200, rows_of(elements));
            }
            return definite(200, rows_of({}));
        };
        SenderDeps deps{backend,
                        catalogue,
                        transport,
                        authority,
                        [this](const SubmitAuditRow& row) {
                            log.push_back("audit:" + row.result);
                            rows.push_back(row);
                            if (on_audit)
                                on_audit(row);
                            return audit_gate ? audit_gate(row) : true;
                        },
                        [this] { return fence; },
                        [this] { return leader; },
                        [this] { return stop.load(); },
                        [this] { return clock; },
                        {},
                        &metrics,
                        JitterFn{[](std::int64_t ceiling) {
                            return ceiling;
                        }},
                        0ms,
                        1,
                        circuit};
        sender = std::make_unique<OutboundSender>(std::move(deps));
        sender->seed_metrics();
    }

    /// A delivered request that was sent as many times as `request_generation` says, whose look is
    /// at `generation` with `rows` rows seen in the generations before it.
    DuplicateLook look_of(std::int32_t request_generation, std::int32_t generation = 1,
                          std::int32_t rows = 0, const char* id = kId,
                          const char* pack = "dup_api") const {
        DuplicateLook look;
        RequestRecord& r = look.request;
        r.id = id;
        r.connection_id = 7;
        r.pack = pack;
        r.pack_version = 1;
        r.pack_digest_hex = to_hex(catalogue.find_pack(pack)->digest());
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.state = S::Delivered;
        r.generation = request_generation;
        r.attempt_no = 2;
        r.expires_at_ms = kYear2100Ms;
        look.generation = generation;
        look.rows = rows;
        look.ends_at_ms = kYear2100Ms;
        return look;
    }

    void set_looks(std::vector<DuplicateLook> looks) {
        backend.looks.clear();
        for (auto& look : looks)
            backend.looks.push_back({std::move(look), false});
    }

    std::size_t tick() { return sender->tick(); }
    double counter(const char* name, const char* key = nullptr, const char* label = nullptr) {
        if (key)
            return metrics.counter(name, {{key, label}}).value();
        return metrics.counter(name).value();
    }
    [[nodiscard]] const DuplicateStep& step(std::size_t i) const {
        return backend.steps.at(i).second;
    }
    [[nodiscard]] std::size_t rows_with(std::string_view result) const {
        return static_cast<std::size_t>(std::ranges::count_if(rows, [&](const SubmitAuditRow& r) {
            return r.action == kAction && r.result == result;
        }));
    }
};

/// Everything a look may say in public places, for the rows and the metrics: no key of any
/// generation, no credential.
void check_nothing_leaks(Rig& rig) {
    std::string text = rig.metrics.serialize();
    for (const auto& r : rig.rows)
        text += r.detail + r.target_id + r.action + r.result;
    for (std::int32_t g = 1; g <= 4; ++g)
        for (const char* id : {kId, kIdB})
            CHECK(text.find(key_of(id, g)) == std::string::npos);
    CHECK(text.find(kSecret) == std::string::npos);
}

/// The last step the look stored came straight after the audit row that records its result.
void check_audited_before_last_step(const Rig& rig) {
    const auto it = std::ranges::find(rig.log.rbegin(), rig.log.rend(), "step:finish");
    REQUIRE(it != rig.log.rend());
    REQUIRE(it + 1 != rig.log.rend());
    CHECK(*(it + 1) == "audit:recorded");
}

} // namespace

TEST_CASE("duplicate look: it reads once per generation, each with its own key, and only reads",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.vendor[key_of(kId, 1)] = 1;
    rig.vendor[key_of(kId, 2)] = 1;
    rig.set_looks({rig.look_of(2)});
    // The first generation: one row. The look goes on to the second and reads nothing else. A tick
    // that made a look returns what it attempted, which is nothing.
    CHECK(rig.tick() == 0);
    REQUIRE(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.size() == 1);
    const auto& first = rig.transport.seen[0];
    CHECK(first.method == "GET");
    CHECK(first.body.empty());
    CHECK(first.url.starts_with("https://records.example.com:443/a/b/api/records"));
    CHECK(first.url.find(key_of(kId, 1)) != std::string::npos);
    CHECK(first.url.find(key_of(kId, 2)) == std::string::npos);
    CHECK(header_value(first, "Authorization") != "");
    // The exact calls of the pass, in order: the claim that found nothing, the look, the audit row
    // before the read, the read, and one step.
    CHECK(rig.log == std::vector<std::string>{"claim", "next_look", "audit:attempted", "send",
                                              "step:advance"});
    REQUIRE(rig.backend.steps.size() == 1);
    CHECK(rig.backend.steps[0].first == kId);
    CHECK(rig.step(0).kind == DuplicateStep::Kind::Advance);
    CHECK(rig.step(0).generation == 1);
    CHECK(rig.step(0).rows == 1);
    CHECK(rig.step(0).delay == 0s);
    CHECK_FALSE(rig.step(0).result.has_value());
    CHECK(rig.backend.writes.empty());
    CHECK(rig.backend.credential_opens == 1);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == kAction);
    CHECK(rig.rows[0].result == "attempted");
    CHECK(rig.rows[0].target_id == kId);
    CHECK(rig.rows[0].detail.find("result=none generations=0 rows=0 reason=none") !=
          std::string::npos);
    CHECK(rig.rows[0].detail.find("connection=7 pack=dup_api definition=create_record") !=
          std::string::npos);
    // Within the interval nothing more is read, whatever is due.
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.steps.size() == 1);
    // After it the second generation is read with the second key; two rows in all: a duplicate.
    rig.clock += 10s;
    CHECK(rig.tick() == 0);
    REQUIRE(rig.transport.sends == 2);
    CHECK(rig.transport.seen[1].url.find(key_of(kId, 2)) != std::string::npos);
    CHECK(rig.transport.seen[1].url.find(key_of(kId, 1)) == std::string::npos);
    REQUIRE(rig.rows.size() == 3);
    CHECK(rig.rows[1].result == "attempted");
    CHECK(rig.rows[1].detail.find("generations=1 rows=1") != std::string::npos);
    // The finding is audited before it is stored.
    CHECK(rig.rows[2].action == kAction);
    CHECK(rig.rows[2].result == "recorded");
    CHECK(rig.rows[2].detail.find("result=duplicate generations=2 rows=2 reason=duplicate_found") !=
          std::string::npos);
    check_audited_before_last_step(rig);
    REQUIRE(rig.backend.steps.size() == 2);
    CHECK(rig.step(1).kind == DuplicateStep::Kind::Finish);
    CHECK(rig.step(1).generation == 2);
    REQUIRE(rig.step(1).result.has_value());
    CHECK(*rig.step(1).result == DuplicateResult::Duplicate);
    CHECK(rig.step(1).rows == 0);
    CHECK(rig.step(1).delay == 0s);
    CHECK(rig.counter(kChecks, "result", "duplicate") == 1.0);
    CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
    CHECK(rig.counter(kChecks, "result", "undecided") == 0.0);
    // Nothing of a request was written, and the look is gone.
    CHECK(rig.backend.writes.empty());
    CHECK(rig.backend.looks.empty());
    for (const auto& r : rig.transport.seen) {
        CHECK(r.method == "GET");
        CHECK(r.body.empty());
    }
    check_nothing_leaks(rig);
}

TEST_CASE("duplicate look: the rows of every generation add up",
          "[outbound_sender][outbound_duplicate]") {
    struct Case {
        const char* name;
        std::int32_t request_generation;
        std::vector<int> rows; ///< rows the vendor lists per generation, from the first
        std::size_t reads;
        DuplicateResult result;
    };
    const std::vector<Case> cases{
        {"the first send's record and the second send's record",
         2,
         {1, 1},
         2,
         DuplicateResult::Duplicate},
        {"only the second send made a record", 2, {0, 1}, 2, DuplicateResult::Clear},
        {"only the first send made a record", 2, {1, 0}, 2, DuplicateResult::Clear},
        {"no record at all", 2, {0, 0}, 2, DuplicateResult::Clear},
        {"one send only", 1, {1}, 1, DuplicateResult::Clear},
        {"two rows under one key", 1, {2}, 1, DuplicateResult::Duplicate},
        {"three generations, the first and the third", 3, {1, 0, 1}, 3, DuplicateResult::Duplicate},
        {"three generations, the second and the third",
         3,
         {0, 1, 1},
         3,
         DuplicateResult::Duplicate},
        {"three generations, one record", 3, {0, 0, 1}, 3, DuplicateResult::Clear},
        {"a replay is one more generation", 4, {0, 1, 0, 1}, 4, DuplicateResult::Duplicate},
        {"the look stops at the second row", 3, {2, 1, 1}, 1, DuplicateResult::Duplicate},
        {"the look stops at the second row, found late",
         3,
         {1, 1, 1},
         2,
         DuplicateResult::Duplicate},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        for (std::size_t g = 0; g < c.rows.size(); ++g)
            rig.vendor[key_of(kId, static_cast<std::int32_t>(g) + 1)] = c.rows[g];
        rig.set_looks({rig.look_of(c.request_generation)});
        for (std::size_t i = 0; i < c.reads; ++i) {
            rig.tick();
            rig.clock += 10s;
        }
        rig.tick();
        // One read per generation read, and then no more.
        CHECK(static_cast<std::size_t>(rig.transport.sends) == c.reads);
        REQUIRE_FALSE(rig.backend.steps.empty());
        const auto& last = rig.backend.steps.back().second;
        CHECK(last.kind == DuplicateStep::Kind::Finish);
        REQUIRE(last.result.has_value());
        CHECK(*last.result == c.result);
        CHECK(rig.backend.steps.size() == c.reads);
        CHECK(rig.backend.looks.empty());
        CHECK(rig.backend.writes.empty());
        CHECK(rig.counter(kChecks, "result", "duplicate") ==
              (c.result == DuplicateResult::Duplicate ? 1.0 : 0.0));
        CHECK(rig.counter(kChecks, "result", "clear") ==
              (c.result == DuplicateResult::Clear ? 1.0 : 0.0));
        const auto& row = rig.rows.back();
        CHECK(row.action == kAction);
        CHECK(row.result == (c.result == DuplicateResult::Clear ? "success" : "recorded"));
        CHECK(row.detail.find(std::string{"result="} +
                              std::string{duplicate_result_name(c.result)}) != std::string::npos);
        check_nothing_leaks(rig);
    }
}

TEST_CASE("duplicate look: a look that was advanced carries its rows to the next generation",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.vendor[key_of(kId, 3)] = 1;
    // Generations 1 and 2 were read before a restart: one row seen. The third gives the second.
    rig.set_looks({rig.look_of(3, 3, 1)});
    rig.tick();
    REQUIRE(rig.backend.steps.size() == 1);
    CHECK(rig.step(0).kind == DuplicateStep::Kind::Finish);
    REQUIRE(rig.step(0).result.has_value());
    CHECK(*rig.step(0).result == DuplicateResult::Duplicate);
    CHECK(rig.step(0).generation == 3);
    CHECK(rig.rows.back().detail.find("generations=3 rows=2") != std::string::npos);
}

TEST_CASE("duplicate look: a pass attempted something first, so it looks at nothing",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.vendor[key_of(kId, 1)] = 1;
    rig.set_looks({rig.look_of(1)});
    // A queued request to send: a plain send of the same class C definition.
    RequestRecord queued = rig.look_of(1).request;
    queued.id = kIdB;
    queued.state = S::Sending;
    queued.generation = 1;
    queued.attempt_no = 1;
    queued.attempt_token = "99999999-8888-7777-6666-555555555555";
    queued.expires_at_ms = kYear2100Ms;
    queued.variables = *canonical_variable_bytes(*rig.catalogue.find("dup_api", "create_record"),
                                                 {{"title", "t"}});
    rig.backend.claimable = queued;
    rig.transport.script = [](const PreparedRequest& request) {
        if (request.method == "POST")
            return definite(201, R"({"id":"abc"})");
        return definite(200, rows_of({}));
    };
    CHECK(rig.tick() == 1);
    CHECK(rig.backend.count_log("next_look") == 0);
    CHECK(rig.transport.sends == 1);
    CHECK(rig.transport.seen[0].method == "POST");
    // The send is a send: its own writes are the only ones. The look comes on the next pass.
    CHECK(rig.backend.writes == std::vector<std::string>{"intent", "settle", "mark"});
    rig.backend.writes.clear();
    CHECK(rig.tick() == 0);
    CHECK(rig.backend.count_log("next_look") == 1);
    CHECK(rig.transport.sends == 2);
    CHECK(rig.transport.seen[1].method == "GET");
    CHECK(rig.backend.writes.empty());
}

TEST_CASE("duplicate look: one vendor read per interval, and the pass ends after it",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    std::vector<DuplicateLook> looks;
    for (int i = 0; i < 3; ++i) {
        rig.vendor[key_of(id_n(i).c_str(), 1)] = 1;
        looks.push_back(rig.look_of(1, 1, 0, id_n(i).c_str()));
    }
    rig.set_looks(std::move(looks));
    rig.tick();
    // The first read ended the pass: the other two were not even asked for.
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.count_log("next_look") == 1);
    CHECK(rig.backend.steps.size() == 1);
    // Five seconds on: a look is found, nothing is read.
    rig.clock += 5s;
    rig.tick();
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.count_log("next_look") == 2);
    CHECK(rig.backend.steps.size() == 1);
    // Ten seconds after the read: the next one.
    rig.clock += 5s;
    rig.tick();
    CHECK(rig.transport.sends == 2);
    rig.clock += 9s;
    rig.tick();
    CHECK(rig.transport.sends == 2);
    rig.clock += 1s;
    rig.tick();
    CHECK(rig.transport.sends == 3);
    CHECK(rig.backend.looks.empty());
    CHECK(rig.counter(kChecks, "result", "clear") == 3.0);
}

TEST_CASE("duplicate look: an overdue look still ends while the interval has not passed, and reads "
          "nothing",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.vendor[key_of(kId, 1)] = 1;
    auto overdue = rig.look_of(2, 2, 1, kIdB);
    overdue.overdue = true;
    rig.set_looks({rig.look_of(1), overdue});
    rig.tick(); // reads the first
    CHECK(rig.transport.sends == 1);
    rig.clock += 3s;
    rig.tick(); // the overdue one ends, with no read
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.steps.size() == 2);
    CHECK(rig.backend.steps[1].first == kIdB);
    CHECK(rig.step(1).kind == DuplicateStep::Kind::Finish);
    REQUIRE(rig.step(1).result.has_value());
    CHECK(*rig.step(1).result == DuplicateResult::NotChecked);
    CHECK(rig.step(1).generation == 2);
    const auto& row = rig.rows.back();
    CHECK(row.action == kAction);
    CHECK(row.result == "recorded");
    CHECK(row.target_id == kIdB);
    CHECK(row.detail.find("result=not_checked generations=1 rows=1 reason=timed_out") !=
          std::string::npos);
    CHECK(rig.counter(kChecks, "result", "not_checked") == 1.0);
    // The audit row came before the step, and neither the connection nor the submitter was asked.
    check_audited_before_last_step(rig);
    CHECK(rig.backend.connection_reads == 1);
    CHECK(rig.backend.writes.empty());
}

TEST_CASE("duplicate look: an overdue look of a connection that cannot be used still ends",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.backend.conn->paused = true;
    rig.authority.verdict = AuthorityVerdict::Denied;
    auto overdue = rig.look_of(2);
    overdue.overdue = true;
    rig.set_looks({overdue});
    rig.tick();
    CHECK(rig.transport.sends == 0);
    CHECK(rig.backend.connection_reads == 0);
    REQUIRE(rig.backend.steps.size() == 1);
    CHECK(rig.step(0).kind == DuplicateStep::Kind::Finish);
    CHECK(*rig.step(0).result == DuplicateResult::NotChecked);
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].result == "recorded");
    // An audit row that cannot be stored: nothing is stored, the look stays due and the pass ends.
    Rig other;
    other.audit_gate = [](const SubmitAuditRow&) {
        return false;
    };
    auto late = other.look_of(2);
    late.overdue = true;
    other.set_looks({late, other.look_of(1, 1, 0, kIdB)});
    other.tick();
    CHECK(other.backend.steps.empty());
    CHECK(other.backend.looks.size() == 2);
    CHECK(other.backend.count_log("next_look") == 1);
    CHECK(other.counter(kChecks, "result", "not_checked") == 0.0);
}

TEST_CASE("duplicate look: a pass examines at most the limit and reads nothing for held looks",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.backend.conn->paused = true;
    std::vector<DuplicateLook> looks;
    for (std::size_t i = 0; i < kMaxLooksPerPass + 5; ++i)
        looks.push_back(rig.look_of(1, 1, 0, id_n(static_cast<int>(i)).c_str()));
    rig.set_looks(std::move(looks));
    rig.tick();
    CHECK(static_cast<std::size_t>(rig.backend.count_log("next_look")) == kMaxLooksPerPass);
    CHECK(rig.backend.steps.size() == kMaxLooksPerPass);
    for (const auto& [id, step] : rig.backend.steps)
        CHECK(step.kind == DuplicateStep::Kind::Defer);
    CHECK(rig.transport.sends == 0);
    CHECK(rig.rows.empty());
    CHECK(rig.backend.writes.empty());
}

TEST_CASE("duplicate look: no pass runs without leadership or after a stop",
          "[outbound_sender][outbound_duplicate]") {
    {
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.fence.reset();
        CHECK(rig.tick() == 0);
        CHECK(rig.backend.count_log("next_look") == 0);
    }
    {
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.leader = false;
        rig.tick();
        CHECK(rig.backend.count_log("next_look") == 0);
        CHECK(rig.transport.sends == 0);
    }
    {
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.stop = true;
        rig.tick();
        CHECK(rig.backend.count_log("next_look") == 0);
        CHECK(rig.transport.sends == 0);
    }
    {
        // The store cannot say: the pass ends, nothing is read.
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.backend.look_error = Err::DbError;
        rig.tick();
        CHECK(rig.backend.count_log("next_look") == 1);
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.steps.empty());
    }
}

TEST_CASE("duplicate look: a send-time check that holds defers the look and reads nothing, one "
          "that denies ends it with the refusal's name",
          "[outbound_sender][outbound_duplicate]") {
    struct Case {
        const char* name;
        std::function<void(Rig&)> arrange;
        const char* ended_with; ///< null: the look is held
    };
    const std::vector<Case> cases{
        {"the connection is paused", [](Rig& r) { r.backend.conn->paused = true; }, nullptr},
        {"the submitter's permission cannot be told",
         [](Rig& r) { r.authority.verdict = AuthorityVerdict::Unknown; }, nullptr},
        {"the permission store throws", [](Rig& r) { r.authority.throws = true; }, nullptr},
        {"the connection read fails",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::StoreUnavailable); },
         nullptr},
        {"the credential cannot be opened now",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialUnavailable; },
         nullptr},
        {"the credential store throws", [](Rig& r) { r.backend.credential_throws = true; },
         nullptr},
        {"the submitter is no longer permitted",
         [](Rig& r) { r.authority.verdict = AuthorityVerdict::Denied; }, "submitter_not_permitted"},
        {"the submitter is a federated one",
         [](Rig& r) { r.backend.looks[0].look.request.submitter = "oidc:bob"; },
         "submitter_not_permitted"},
        {"the connection is gone",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::NotFound); },
         "connection_removed"},
        {"the connection no longer allows the definition",
         [](Rig& r) {
             r.backend.conn->spec.allowed = {{"dup_api", "find_record"}};
         },
         "definition_not_allowed"},
        {"the definition is gone from the pack",
         [](Rig& r) {
             r.backend.looks[0].look.request.definition_id = "gone";
             r.backend.conn->spec.allowed.push_back({"dup_api", "gone"});
         },
         "definition_not_shipped"},
        {"the definition is no longer a class C mutation",
         [](Rig& r) { r.backend.looks[0].look.request.definition_id = "find_record"; },
         "definition_not_shipped"},
        {"the pack changed",
         [](Rig& r) { r.backend.looks[0].look.request.pack_digest_hex = std::string(64, '0'); },
         "pack_changed"},
        {"the credential is missing",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialMissing; },
         "credential_missing"},
        {"the credential was sealed for another destination",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialMismatch; },
         "credential_mismatch"},
        {"the credential does not fit its header", [](Rig& r) { r.backend.secret = "bad\tsecret"; },
         "inject_failed"},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        rig.set_looks({rig.look_of(2, 2, 1)});
        c.arrange(rig);
        CHECK(rig.tick() == 0);
        // No read, no write to a request, no refusal or release metric of requests.
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.writes.empty());
        CHECK(rig.counter(kPaced) == 0.0);
        CHECK(rig.counter(kStale) == 0.0);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.backend.steps[0].first == kId);
        CHECK(rig.step(0).generation == 2);
        if (c.ended_with == nullptr) {
            CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
            CHECK(rig.step(0).delay >= 1s);
            CHECK(rig.rows.empty());
            CHECK(rig.counter(kChecks, "result", "not_checked") == 0.0);
            CHECK(rig.counter(kChecks, "result", "undecided") == 0.0);
        } else {
            CHECK(rig.step(0).kind == DuplicateStep::Kind::Finish);
            REQUIRE(rig.step(0).result.has_value());
            CHECK(*rig.step(0).result == DuplicateResult::NotChecked);
            REQUIRE(rig.rows.size() == 1);
            CHECK(rig.rows[0].action == kAction);
            CHECK(rig.rows[0].result == "recorded");
            CHECK(rig.rows[0].detail.find("result=not_checked generations=1 rows=1 reason=" +
                                          std::string{c.ended_with}) != std::string::npos);
            CHECK(rig.counter(kChecks, "result", "not_checked") == 1.0);
            CHECK(rig.counter(kRefused, "reason", c.ended_with) == 0.0);
        }
        check_nothing_leaks(rig);
    }
}

TEST_CASE("duplicate look: a held look is read again once the hold ends",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.vendor[key_of(kId, 1)] = 1;
    rig.backend.conn->paused = true;
    rig.set_looks({rig.look_of(1)});
    rig.tick();
    CHECK(rig.transport.sends == 0);
    REQUIRE(rig.backend.steps.size() == 1);
    CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
    // Resumed, and due again (the store's wait has passed).
    rig.backend.conn->paused = false;
    rig.backend.looks[0].hidden = false;
    rig.clock += 10s;
    rig.tick();
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.steps.size() == 2);
    CHECK(rig.step(1).kind == DuplicateStep::Kind::Finish);
    CHECK(*rig.step(1).result == DuplicateResult::Clear);
}

TEST_CASE("duplicate look: an answer that decides nothing defers the same generation",
          "[outbound_sender][outbound_duplicate]") {
    struct Case {
        const char* name;
        SendResult answer;
    };
    const std::vector<Case> cases{
        {"the vendor never answered", lost_response()},
        {"the destination could not be reached", not_sent_result()},
        {"a 503", definite(503, "{}")},
        {"a cut list", cut_200()},
        {"a list that is not JSON", definite(200, "not json")},
        {"a row of another key", definite(200, rows_of({element("someone-else")}))},
        {"one row of ours and one of another key",
         definite(200, rows_of({element(key_of(kId, 1)), element("someone-else")}))},
        {"a partial list", definite(206, rows_of({element(key_of(kId, 1))}))},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        rig.set_looks({rig.look_of(2)});
        rig.transport.script = [&c](const PreparedRequest&) {
            return c.answer;
        };
        rig.tick();
        REQUIRE(rig.transport.sends == 1);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
        CHECK(rig.step(0).generation == 1);
        CHECK(rig.step(0).delay >= 1s);
        // Only the row before the read: an answer that decided nothing writes no outcome row.
        CHECK(rig.rows.size() == 1);
        CHECK(rig.rows_with("attempted") == 1);
        CHECK(rig.counter(kChecks, "result", "undecided") == 1.0);
        CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
        CHECK(rig.counter(kChecks, "result", "duplicate") == 0.0);
        CHECK(rig.backend.writes.empty());
    }
}

TEST_CASE("duplicate look: an exception in the read defers the look and counts a failure",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.set_looks({rig.look_of(1)});
    rig.transport.throws = true;
    rig.tick();
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.steps.size() == 1);
    CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
    CHECK(rig.step(0).delay >= 1s);
    CHECK(rig.counter(kChecks, "result", "undecided") == 1.0);
    CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 1.0);
    CHECK(rig.backend.writes.empty());
    CHECK(rig.rows.size() == 1);
    // A read made counts against the interval, a thrown one too.
    rig.transport.throws = false;
    rig.backend.looks[0].hidden = false;
    rig.clock += 5s;
    rig.tick();
    CHECK(rig.transport.sends == 1);
    rig.clock += 5s;
    rig.tick();
    CHECK(rig.transport.sends == 2);
}

TEST_CASE("duplicate look: a 429, a 401 and a Retry-After hold as for a check",
          "[outbound_sender][outbound_duplicate]") {
    {
        // A throttle holds the quota group: the connection is left out of the next look.
        Rig rig;
        rig.backend.hide_on_defer = false;
        rig.set_looks({rig.look_of(1)});
        auto answer = definite(429, "{}");
        answer.core.response_headers = {{"Retry-After", "120"}};
        rig.transport.script = [answer](const PreparedRequest&) {
            return answer;
        };
        rig.tick();
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
        CHECK(rig.step(0).delay >= 120s);
        CHECK(rig.counter(kChecks, "result", "undecided") == 1.0);
        rig.clock += 10s;
        rig.tick();
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.backend.excluded_seen.size() >= 2);
        CHECK(rig.backend.excluded_seen.back() == std::vector<std::int64_t>{7});
        CHECK(rig.backend.steps.size() == 1);
        // Once the hold has run out the look is read again.
        rig.clock += 130s;
        rig.tick();
        CHECK(rig.transport.sends == 2);
        CHECK(rig.backend.writes.empty());
    }
    {
        // A refused credential holds the connection: the next look finds it spaced and waits.
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.transport.script = [](const PreparedRequest&) {
            return definite(401, "{}");
        };
        rig.tick();
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).delay == kAuthHold);
        rig.backend.looks[0].hidden = false; // due again
        rig.clock += 10s;
        rig.tick();
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.backend.steps.size() == 2);
        CHECK(rig.step(1).kind == DuplicateStep::Kind::Defer);
        CHECK(rig.rows.size() == 1); // no second attempt row: nothing was read
        CHECK(rig.counter(kPaced) == 0.0);
        CHECK(rig.backend.writes.empty());
    }
    {
        // A 503 waits the backoff of a first try.
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.transport.script = [](const PreparedRequest&) {
            return definite(503, "{}");
        };
        rig.tick();
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).delay == kBackoffBase);
    }
}

TEST_CASE("duplicate look: five failed reads open the circuit, which then holds the look back",
          "[outbound_sender][outbound_duplicate]") {
    Rig rig;
    rig.backend.hide_on_defer = false;
    rig.set_looks({rig.look_of(1)});
    rig.transport.script = [](const PreparedRequest&) {
        return definite(503, "{}");
    };
    for (int i = 0; i < 5; ++i) {
        rig.tick();
        rig.clock += 10s;
    }
    CHECK(rig.transport.sends == 5);
    CHECK(rig.circuit->counts().open == 1);
    // The connection is listed for the next look and the store leaves it out.
    rig.tick();
    REQUIRE_FALSE(rig.backend.excluded_seen.empty());
    CHECK(rig.backend.excluded_seen.back() == std::vector<std::int64_t>{7});
    CHECK(rig.transport.sends == 5);
    // A look that reaches the open circuit anyway is held, not read, and adds to no request metric.
    rig.backend.honour_exclusion = false;
    rig.backend.hide_on_defer = true;
    const auto steps = rig.backend.steps.size();
    rig.clock += 10s;
    rig.tick();
    CHECK(rig.transport.sends == 5);
    REQUIRE(rig.backend.steps.size() == steps + 1);
    CHECK(rig.backend.steps.back().second.kind == DuplicateStep::Kind::Defer);
    CHECK(rig.counter(kCircuitDeferred) == 0.0);
    CHECK(rig.counter(kPaced) == 0.0);
    CHECK(rig.backend.writes.empty());
}

TEST_CASE("duplicate look: a quota unit and a breaker permit are given back on every exit before "
          "the read",
          "[outbound_sender][outbound_duplicate]") {
    struct Row {
        const char* name;
        std::function<void(Rig&)> arrange;
        std::function<void(Rig&)> disarm;
    };
    const std::vector<Row> rows{
        {"the credential cannot be opened",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialUnavailable; },
         [](Rig& r) {
             r.backend.credential_error.reset();
         }},
        {"the credential store throws", [](Rig& r) { r.backend.credential_throws = true; },
         [](Rig& r) {
             r.backend.credential_throws = false;
         }},
        {"the credential does not fit its header", [](Rig& r) { r.backend.secret = "bad\tsecret"; },
         [](Rig& r) {
             r.backend.secret = kSecret;
         }},
        {"the attempt row cannot be stored",
         [](Rig& r) {
             r.audit_gate = [](const SubmitAuditRow&) {
                 return false;
             };
         },
         [](Rig& r) {
             r.audit_gate = nullptr;
         }},
        {"leadership is lost after the attempt row",
         [](Rig& r) {
             r.on_audit = [&r](const SubmitAuditRow&) {
                 r.leader = false;
             };
         },
         [](Rig& r) {
             r.on_audit = nullptr;
             r.leader = true;
         }},
        {"the look has no time left for a read",
         [](Rig& r) {
             r.on_audit = [&r](const SubmitAuditRow&) {
                 r.clock += 85s;
             };
         },
         [](Rig& r) {
             r.on_audit = nullptr;
         }},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        rig.vendor[key_of(kId, 1)] = 1;
        const auto look = rig.look_of(1, 1, 0, kId, "dup_budget_api");
        rig.set_looks({look});
        row.arrange(rig);
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.writes.empty());
        // A unit left reserved would make the next look wait to learn the budget; a permit left
        // behind would keep the circuit's trial slot.
        row.disarm(rig);
        rig.set_looks({look});
        rig.clock += 200s;
        rig.tick();
        CHECK(rig.transport.sends == 1);
        CHECK(rig.circuit->counts().open == 0);
        CHECK(rig.circuit->counts().half_open == 0);
    }
}

TEST_CASE("duplicate look: a failed audit row before the read means no read, after it no result",
          "[outbound_sender][outbound_duplicate]") {
    {
        Rig rig;
        rig.vendor[key_of(kId, 1)] = 1;
        rig.audit_gate = [](const SubmitAuditRow&) {
            return false;
        };
        rig.set_looks({rig.look_of(1), rig.look_of(1, 1, 0, kIdB)});
        rig.tick();
        CHECK(rig.transport.sends == 0);
        // The look is moved on and the pass ends: the other look is not even asked for.
        CHECK(rig.backend.count_log("next_look") == 1);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
        CHECK(rig.rows.size() == 1);
    }
    {
        Rig rig;
        rig.vendor[key_of(kId, 1)] = 1;
        rig.audit_gate = [](const SubmitAuditRow& row) {
            return row.result == "attempted";
        };
        rig.set_looks({rig.look_of(1)});
        rig.tick();
        // Read, but the finding row was not stored, so nothing is stored and nothing is counted.
        CHECK(rig.transport.sends == 1);
        CHECK(rig.backend.steps.empty());
        CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
        CHECK(rig.backend.looks.size() == 1);
        // The read is repeated later, and with the audit store back the look ends.
        rig.audit_gate = nullptr;
        rig.clock += 10s;
        rig.tick();
        CHECK(rig.transport.sends == 2);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).kind == DuplicateStep::Kind::Finish);
        CHECK(rig.counter(kChecks, "result", "clear") == 1.0);
    }
}

TEST_CASE("duplicate look: a step that is refused, fails or loses leadership counts nothing",
          "[outbound_sender][outbound_duplicate]") {
    {
        // Another leader owns the look now: the fenced store write is refused.
        Rig rig;
        rig.vendor[key_of(kId, 1)] = 1;
        rig.backend.step_result = false;
        rig.set_looks({rig.look_of(1)});
        rig.tick();
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
        CHECK(rig.backend.writes.empty());
    }
    {
        Rig rig;
        rig.vendor[key_of(kId, 1)] = 1;
        rig.backend.step_error = Err::DbError;
        rig.set_looks({rig.look_of(1)});
        rig.tick();
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
        CHECK(rig.backend.looks.size() == 1);
    }
    {
        // Leadership is lost during the read: no outcome row, no step.
        Rig rig;
        rig.set_looks({rig.look_of(1)});
        rig.transport.script = [&rig](const PreparedRequest&) {
            rig.fence.reset();
            return definite(200, rows_of({element(key_of(kId, 1))}));
        };
        rig.tick();
        CHECK(rig.transport.sends == 1);
        CHECK(rig.backend.steps.empty());
        CHECK(rig.rows.size() == 1);
        CHECK(rig.counter(kChecks, "result", "clear") == 0.0);
        CHECK(rig.backend.writes.empty());
    }
}

TEST_CASE("duplicate look: the access token of an OAuth connection is fetched, or the look is held",
          "[outbound_sender][outbound_duplicate]") {
    {
        Rig rig(true);
        rig.vendor[key_of(kId, 1)] = 1;
        rig.set_looks({rig.look_of(1)});
        rig.tick();
        CHECK(rig.transport.token_calls == 1);
        REQUIRE(rig.transport.sends == 1);
        CHECK(header_value(rig.transport.seen[0], "Authorization") ==
              "Bearer ACCESS-TOKEN-VALUE-1");
        CHECK(rig.transport.seen[0].method == "GET");
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(*rig.step(0).result == DuplicateResult::Clear);
        CHECK(rig.backend.writes.empty());
    }
    {
        Rig rig(true);
        rig.transport.token_status = 500;
        rig.set_looks({rig.look_of(1)});
        rig.tick();
        CHECK(rig.transport.token_calls >= 1);
        CHECK(rig.transport.sends == 0);
        REQUIRE(rig.backend.steps.size() == 1);
        CHECK(rig.step(0).kind == DuplicateStep::Kind::Defer);
        CHECK(rig.rows_with("attempted") == 0);
        CHECK(rig.backend.writes.empty());
    }
}

TEST_CASE("duplicate look: the series are seeded at zero and no look touches a request metric",
          "[outbound_sender][outbound_duplicate][metrics]") {
    Rig rig;
    const std::string text = rig.metrics.serialize();
    for (const char* label : {"clear", "duplicate", "undecided", "not_checked"})
        CHECK(text.find(std::string{kChecks} + "{result=\"" + label + "\"} 0") !=
              std::string::npos);
    CHECK(text.find(std::string{"# TYPE "} + kChecks + " counter") != std::string::npos);
    // A whole look leaves the check, retry and refusal series of requests where they were.
    rig.vendor[key_of(kId, 1)] = 1;
    rig.set_looks({rig.look_of(1)});
    rig.tick();
    CHECK(rig.counter("yuzu_server_outbound_probes_total", "finding", "one") == 0.0);
    CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "not_sent") == 0.0);
    CHECK(rig.counter(kChecks, "result", "clear") == 1.0);
    // Closed labels only.
    CHECK(text.find(std::string{kChecks} + "{result=\"other\"}") == std::string::npos);
}

TEST_CASE("duplicate look[security]: no key, credential or vendor text reaches a log line, a row "
          "or a metric; a duplicate is one error line with ids only",
          "[outbound_sender][outbound_duplicate][security]") {
    std::ostringstream log;
    auto logger = std::make_shared<spdlog::logger>(
        "outbound_sender_duplicate_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
    logger->set_level(spdlog::level::trace);
    const auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    Rig rig;
    rig.vendor[key_of(kId, 1)] = 1;
    rig.vendor[key_of(kId, 2)] = 1;
    rig.set_looks({rig.look_of(2)});
    rig.tick();
    rig.clock += 10s;
    rig.tick();
    // A vendor text in an answer that decides nothing.
    rig.set_looks({rig.look_of(1, 1, 0, kIdB)});
    rig.transport.script = [](const PreparedRequest&) {
        return definite(503, R"({"msg":"VENDOR-TEXT-DO-NOT-LEAK"})");
    };
    rig.clock += 10s;
    rig.tick();
    spdlog::set_default_logger(previous);
    logger->flush();
    const std::string text = log.str();
    CHECK(text.find("found more than one record") != std::string::npos);
    CHECK(text.find(kId) != std::string::npos);
    CHECK(text.find("connection 7") != std::string::npos);
    std::size_t errors = 0;
    for (std::size_t at = text.find("found more than one record"); at != std::string::npos;
         at = text.find("found more than one record", at + 1))
        ++errors;
    CHECK(errors == 1);
    for (std::int32_t g = 1; g <= 3; ++g)
        for (const char* id : {kId, kIdB})
            CHECK(text.find(key_of(id, g)) == std::string::npos);
    CHECK(text.find(kSecret) == std::string::npos);
    CHECK(text.find("VENDOR-TEXT-DO-NOT-LEAK") == std::string::npos);
    CHECK(rig.metrics.serialize().find("VENDOR-TEXT-DO-NOT-LEAK") == std::string::npos);
    check_nothing_leaks(rig);
}
