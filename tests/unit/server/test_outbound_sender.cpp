/**
 * test_outbound_sender.cpp -- PR 1.6 (outbound REST engine): the sender (outbound_sender.hpp) over
 * a fake store, a fake transport, a fake audit sink and a fake submitter authority. No Postgres.
 * The order of one attempt, every send-time refusal and hold, what is written before a send, the
 * result table, the stale-settle path, the wipe and what an audit row may hold.
 */
#include "outbound_sender.hpp"

#include "outbound_audit_reconciler.hpp"
#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_replay_preview.hpp"
#include "outbound_request_support.hpp"
#include "outbound_submit_common.hpp"

#include <catch2/catch_test_macros.hpp>
#include <spdlog/sinks/ostream_sink.h>
#include <spdlog/spdlog.h>
#include <yuzu/metrics.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace yuzu::server::outbound;
using namespace std::chrono_literals;
using Err = RequestError;
using S = RequestState;

namespace {

const char* sender_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": "example_api", "version": 1,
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
              {"status_lo": 429, "status_hi": 429, "outcome": "throttled"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "create_traced", "effect": "mutation", "method": "post",
    "path_segments": ["api", "traced"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "trace": {"$request_id": true}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}},
   {"id": "ping", "effect": "read", "method": "get"}]
})json";
}

/// A pack whose rules read conditions: a class D mutation and a class C one with the same rules.
std::string conditions_pack_json() {
    const auto mutation = [](std::string_view id, std::string_view body, std::string_view cls) {
        return std::string{R"json({"id": ")json"} + std::string{id} +
               R"json(", "effect": "mutation", "method": "post", "path_segments": ["api", ")json" +
               std::string{id} + R"json("],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": )json" +
               std::string{body} + R"json(,
    "rules": [{"status_lo": 200, "status_hi": 200, "outcome": "delivered",
               "when": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
                         "op": "eq", "value": 0}]},
              {"status_lo": 200, "status_hi": 200, "outcome": "ambiguous",
               "when": [{"count": {"list": "/items", "field": "/state", "equals": "failed"},
                         "op": "gt", "value": 0}]}],
    "guarantee": )json" +
               std::string{cls} + "}";
    };
    return R"json({
  "pack_format": 1, "registry_version": 7, "name": "conditions_api", "version": 1,
  "definitions": [)json" +
           mutation("create_record", R"json({"title": {"$var": "title"}})json",
                    R"json({"class": "none"})json") +
           "," +
           mutation("create_checked",
                    R"json({"title": {"$var": "title"}, "ref": {"$wire_key": true}})json",
                    R"json({"class": "probe_reconcile", "body_pointer": "/ref",
                  "probe": "find_record", "settle_delay_seconds": 30, "on_absent": "hold"})json") +
           R"json(,
   {"id": "find_record", "effect": "read", "method": "get", "path_segments": ["api", "records"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref"}}]
})json";
}

/// A pack whose one mutation only starts a job (registry version 8). A 202 holds the job's
/// reference; a 200 with an id is a job that finished at once. The read `check_job` is the poll.
const char* jobs_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 8, "name": "jobs_api", "version": 1,
  "definitions": [
   {"id": "start_job", "effect": "mutation", "method": "post", "path_segments": ["api", "jobs"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 200, "status_hi": 200, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 202, "status_hi": 202, "outcome": "job_started"},
              {"status_lo": 302, "status_hi": 302, "outcome": "effect_assumed"}],
    "job": {"reference": "/job/id", "poll": "check_job", "interval_seconds": 30,
            "max_wait_seconds": 3600,
            "succeeded": [{"pointer": "/state", "op": "eq", "value": "done"}],
            "failed": [{"pointer": "/state", "op": "eq", "value": "failed"}],
            "running": [{"pointer": "/state", "op": "eq", "value": "running"}]},
    "guarantee": {"class": "none"}},
   {"id": "check_job", "effect": "read", "method": "get",
    "path_segments": ["api", "jobs", {"$job_ref": true}]}]
})json";
}

/// A pack that declares the headers that carry its budget: the count left in the window and the
/// time the window ends, as epoch seconds. `scope` is "group" or "definition". It has two
/// definitions, so a budget shared by both and one kept per definition can be told apart.
std::string budget_pack_json(const std::string& name, const std::string& scope) {
    const std::string definition = R"json(
   {"id": "ID", "effect": "mutation", "method": "post",
    "path_segments": ["api", "ID"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}},
    "extraction": [{"name": "ref", "source": "json_pointer", "pointer": "/id",
                    "is_reference": true}],
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"},
              {"status_lo": 400, "status_hi": 400, "outcome": "rejected"},
              {"status_lo": 429, "status_hi": 429, "outcome": "throttled"}],
    "guarantee": {"class": "receiver_dedup", "carrier": "header", "header": "Idempotency-Key",
                  "scope": "account", "same_key_diff": "refused", "window_seconds": 86400}})json";
    const auto one = [&](const std::string& id) {
        std::string text = definition;
        for (std::size_t at = text.find("ID"); at != std::string::npos; at = text.find("ID", at))
            text.replace(at, 2, id);
        return text;
    };
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": ")json" +
           name + R"json(", "version": 1,
  "evidence": {"receiver_dedup": {"source": "vendor_documentation",
      "reference": "Example API guide, section 4", "note": "One effect per key for 24 hours."}},
  "throttle": {"limit": "X-RateLimit-Limit", "remaining": "X-RateLimit-Remaining",
               "reset": {"header": "X-RateLimit-Reset", "form": "epoch_seconds"},
               "scope": ")json" +
           scope + R"json("},
  "definitions": [)json" +
           one("create_record") + "," + one("create_other") + "\n  ]\n}";
}

/// A pack with three class C mutations (each carries the wire key in its body) and their check
/// requests: `find_record` reads no reference, `find_ref` reads the vendor's record id, and
/// `find_strict` refuses a 200 answer that holds an `error` field.
const char* probe_pack_json() {
    return R"json({
  "pack_format": 1, "registry_version": 6, "name": "probe_api", "version": 1,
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
    "matches": {"result_pointer": "/result", "key_pointer": "/ref"}},
   {"id": "create_ref", "effect": "mutation", "method": "post",
    "path_segments": ["api", "refs"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "ref": {"$wire_key": true}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_ref",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_ref", "effect": "read", "method": "get", "path_segments": ["api", "refs"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}},
              {"name": "limit", "value": "2"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref", "reference_pointer": "/id"}},
   {"id": "create_strict", "effect": "mutation", "method": "post",
    "path_segments": ["api", "strict"],
    "variables": [{"name": "title", "type": "string", "data_class": "operational", "max_len": 200}],
    "body_template": {"title": {"$var": "title"}, "ref": {"$wire_key": true}},
    "rules": [{"status_lo": 201, "status_hi": 201, "pointer": "/id", "outcome": "delivered"}],
    "guarantee": {"class": "probe_reconcile", "body_pointer": "/ref", "probe": "find_strict",
                  "settle_delay_seconds": 30, "on_absent": "hold"}},
   {"id": "find_strict", "effect": "read", "method": "get", "path_segments": ["api", "strict"],
    "query": [{"name": "filter", "value": {"$key_filter": "ref"}},
              {"name": "limit", "value": "2"}],
    "rules": [{"status_lo": 200, "status_hi": 200, "pointer": "/error", "outcome": "rejected"}],
    "matches": {"result_pointer": "/result", "key_pointer": "/ref"}}]
})json";
}

/// The probe pack under another name, with a budget kept per definition.
std::string probe_budget_pack_json() {
    std::string text = probe_pack_json();
    const auto swap = [&text](std::string_view from, std::string_view to) {
        const auto at = text.find(from);
        if (at == std::string::npos)
            throw std::runtime_error("the probe pack fixture lost an anchor");
        text.replace(at, from.size(), to);
    };
    swap("\"probe_api\"", "\"probe_def_api\"");
    swap("\"definitions\": [",
         R"json("throttle": {"limit": "X-RateLimit-Limit", "remaining": "X-RateLimit-Remaining",
               "reset": {"header": "X-RateLimit-Reset", "form": "epoch_seconds"},
               "scope": "definition"},
  "definitions": [)json");
    return text;
}

DefinitionCatalogue make_catalogue() {
    std::vector<Pack> packs;
    for (const std::string& text :
         {std::string{sender_pack_json()}, budget_pack_json("budget_api", "group"),
          budget_pack_json("budget_def_api", "definition"), std::string{probe_pack_json()},
          probe_budget_pack_json(), conditions_pack_json(), std::string{jobs_pack_json()}}) {
        auto pack = parse_pack(text);
        if (!pack)
            throw std::runtime_error("fixture pack refused at " + pack.error().where);
        packs.push_back(std::move(*pack));
    }
    return DefinitionCatalogue{std::move(packs)};
}

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";
constexpr const char* kToken = "99999999-8888-7777-6666-555555555555";
constexpr const char* kSecret = "SECRET-TOKEN-VALUE";
constexpr const char* kTitle = "TITLE-VALUE-123";
constexpr const char* kVendorText = "VENDOR-TEXT-DO-NOT-LEAK";

class FakeBackend final : public SenderBackend {
public:
    std::vector<std::string>* log = nullptr; ///< shared event log
    std::function<void()> on_intent;         ///< runs inside record_send_intent
    std::function<void()> on_claim;          ///< runs inside claim_next, after the claim
    bool is_open = true;
    std::vector<RequestRecord> queue;
    std::expected<Connection, ConnectionError> conn; ///< what every connection id answers
    /// Connections that answer for themselves; any other id gets `conn`.
    std::map<std::int64_t, std::expected<Connection, ConnectionError>> by_id;
    std::optional<ConnectionError> credential_error; ///< empty: the credential opens
    RequestResult<bool> intent = true;
    RequestResult<bool> settle_result = true;
    RequestResult<bool> release_result = true;
    RequestResult<ReclaimCounts> reclaim = ReclaimCounts{};
    std::optional<Err> expire_error;        ///< empty: expire_due answers
    std::vector<std::string> expired_ids;   ///< what expire_due answers when it does not fail
    std::optional<Err> claim_error;         ///< empty: claim_next answers
    RequestResult<bool> late_result = true; ///< what record_late_result answers
    RequestResult<bool> mark_result = true; ///< what mark_audit_written answers
    std::int64_t owed = 0;                  ///< what count_audit_owed answers
    std::int64_t oldest_age = 0;            ///< what oldest_audit_owed_age_seconds answers
    std::optional<Err> oldest_error;        ///< empty: oldest_audit_owed_age_seconds answers
    int oldest_reads = 0;                   ///< how many times it was asked
    std::string secret = kSecret;           ///< the credential bytes open_credential gives
    int connection_reads = 0;
    int credential_opens = 0;
    std::optional<std::int64_t> opened_revision;
    std::vector<SettleSpec> settles;
    std::vector<ReleaseSpec> releases;
    std::vector<std::optional<std::chrono::seconds>> intent_delays; ///< probe_delay of each intent
    int overdue_calls = 0;            ///< how many times end_overdue_probes was asked
    int overdue_at_claim = -1;        ///< overdue_calls when claim_next was first asked
    std::size_t overdue_ended = 0;    ///< what end_overdue_probes answers when it does not fail
    std::optional<Err> overdue_error; ///< empty: end_overdue_probes answers
    std::vector<std::pair<std::string, std::string>> late; ///< (token, result)
    std::vector<std::int32_t> marked;
    std::vector<std::string> marked_reasons; ///< the reason each mark named
    std::optional<LeaderFence> last_fence;
    /// True: claim_next skips queued requests of the connections it is told to leave out. False
    /// (the default): it ignores the set, so a held connection is claimed and given back.
    bool honour_exclusion = false;
    std::vector<std::int64_t> excluded_seen; ///< the set the last claim_next was given
    std::vector<std::int64_t> claimed;       ///< the connection of every request claimed

    void note(const std::string& what) const {
        if (log)
            log->push_back(what);
    }

    bool open() const override { return is_open; }
    RequestResult<std::vector<std::string>> expire_due(std::size_t) override {
        note("expire");
        if (expire_error)
            return std::unexpected(*expire_error);
        return expired_ids;
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t, const LeaderFence& f) override {
        note("reclaim");
        last_fence = f;
        return reclaim;
    }
    RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence& f, std::chrono::seconds,
               std::span<const std::int64_t> excluded_connections) override {
        note("claim");
        last_fence = f;
        if (overdue_at_claim < 0)
            overdue_at_claim = overdue_calls;
        excluded_seen.assign(excluded_connections.begin(), excluded_connections.end());
        if (claim_error)
            return std::unexpected(*claim_error);
        auto next = queue.begin();
        if (honour_exclusion) {
            next = std::ranges::find_if(queue, [&](const RequestRecord& request) {
                return std::ranges::find(excluded_connections, request.connection_id) ==
                       excluded_connections.end();
            });
        }
        if (next == queue.end())
            return std::optional<RequestRecord>{};
        auto r = *next;
        queue.erase(next);
        claimed.push_back(r.connection_id);
        if (on_claim)
            on_claim();
        return std::optional<RequestRecord>{std::move(r)};
    }
    RequestResult<bool>
    record_send_intent(std::string_view, std::string_view, const LeaderFence&,
                       std::optional<std::chrono::seconds> probe_delay) override {
        note("intent");
        intent_delays.push_back(probe_delay);
        if (on_intent)
            on_intent();
        return intent;
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t, const LeaderFence& f) override {
        ++overdue_calls;
        last_fence = f;
        if (overdue_error)
            return std::unexpected(*overdue_error);
        return overdue_ended;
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
        return settle_result;
    }
    RequestResult<bool> release_unsent(std::string_view, std::string_view, const ReleaseSpec& spec,
                                       const LeaderFence&) override {
        note("release");
        releases.push_back(spec);
        return release_result;
    }
    RequestResult<bool> record_late_result(std::string_view, std::string_view token,
                                           std::string_view result) override {
        note("late");
        late.emplace_back(std::string{token}, std::string{result});
        return late_result;
    }
    RequestResult<bool> mark_audit_written(std::string_view, std::int32_t attempt_no,
                                           std::string_view outcome_reason) override {
        note("mark");
        marked.push_back(attempt_no);
        marked_reasons.emplace_back(outcome_reason);
        return mark_result;
    }
    RequestResult<std::int64_t> count_audit_owed() const override { return owed; }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override {
        ++const_cast<FakeBackend*>(this)->oldest_reads;
        if (oldest_error)
            return std::unexpected(*oldest_error);
        return oldest_age;
    }
    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        ++const_cast<FakeBackend*>(this)->connection_reads;
        if (const auto found = by_id.find(id); found != by_id.end())
            return found->second;
        return conn;
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection& snapshot) const override {
        auto* self = const_cast<FakeBackend*>(this);
        ++self->credential_opens;
        self->opened_revision = snapshot.revision;
        note("open_credential");
        if (credential_error)
            return std::unexpected(*credential_error);
        const std::string text = secret;
        yuzu::server::SecureBuffer buf(text.size());
        std::copy(text.begin(), text.end(), buf.data());
        return OpenedCredential{std::move(buf), 0, 0, 0, text.size()};
    }
};

class FakeTransport final : public OutboundTransport {
public:
    std::vector<std::string>* log = nullptr;
    SendResult result;
    bool throws = false;
    int sends = 0;
    std::optional<PreparedRequest> seen;
    std::optional<Deadline> deadline;
    /// When set, answers in place of `result` (it may move a clock or run another attempt).
    std::function<SendResult(const PreparedRequest&)> script;
    SendResult send(const PreparedRequest& request, Deadline d) override {
        ++sends;
        if (log)
            log->push_back("send");
        seen = request;
        deadline = d;
        if (throws)
            throw std::runtime_error("transport blew up");
        if (script)
            return script(request);
        return result;
    }
};

class FakeAuthority final : public SubmitterAuthority {
public:
    AuthorityVerdict verdict = AuthorityVerdict::Permitted;
    bool throws = false;
    mutable std::string asked;
    AuthorityVerdict check(std::string_view submitter) const override {
        asked = std::string{submitter};
        if (throws)
            throw std::runtime_error("authority blew up");
        return verdict;
    }
};

SendResult definite(int status, const std::string& body = R"({"id":"abc"})") {
    SendResult r;
    r.core.outcome = SendOutcome::Definite;
    r.core.reason = OutcomeReason::Complete;
    r.core.status = status;
    r.core.response_body = body;
    return r;
}

struct Rig {
    std::vector<std::string> log;
    FakeBackend backend;
    FakeTransport transport;
    FakeAuthority authority;
    DefinitionCatalogue catalogue = make_catalogue();
    yuzu::MetricsRegistry metrics;
    std::vector<SubmitAuditRow> rows;
    bool audit_ok = true;
    bool fail_action_only = false;
    std::string fail_action;
    std::optional<LeaderFence> fence = LeaderFence{"server_background_leader", 77};
    bool leader = true;
    std::atomic<bool> stop{false};
    std::function<void(const SubmitAuditRow&)> on_audit;
    std::chrono::steady_clock::time_point clock = std::chrono::steady_clock::now();
    std::vector<std::string> wiped_values; ///< the injected header value as the observer saw it
    std::unique_ptr<OutboundSender> sender;

    /// `interval`: the pacer's minimum interval (zero keeps the old cases free of spacing);
    /// `workers`: what run() starts. The jitter always answers the ceiling, so a delay is exact.
    /// `identities`: where the client key of a connection that names a client certificate is read.
    explicit Rig(std::chrono::milliseconds interval = 0ms, std::size_t workers = 1,
                 bool process_jitter = false, const ClientIdentitySource* identities = nullptr) {
        backend.log = &log;
        transport.log = &log;
        transport.result = definite(201);
        Connection c;
        c.id = 7;
        c.revision = 4;
        c.spec.slug = "records";
        c.spec.host = "records.example.com";
        c.spec.path_prefix = "/a/b";
        c.spec.auth = AuthScheme::BearerStatic;
        c.spec.allowed = {{"example_api", "create_record"},    {"example_api", "ping"},
                          {"budget_api", "create_record"},     {"budget_api", "create_other"},
                          {"budget_def_api", "create_record"}, {"budget_def_api", "create_other"},
                          {"probe_def_api", "create_record"},  {"probe_api", "create_record"},
                          {"probe_api", "find_record"},        {"probe_api", "create_ref"},
                          {"probe_api", "find_ref"},           {"probe_api", "create_strict"},
                          {"probe_api", "find_strict"}};
        for (const char* id : {"create_record", "create_checked", "find_record"})
            c.spec.allowed.push_back({"conditions_api", id});
        c.spec.allowed.push_back({"jobs_api", "start_job"});
        backend.conn = c;
        backend.queue.push_back(record());
        SenderDeps deps{backend,
                        catalogue,
                        transport,
                        authority,
                        [this](const SubmitAuditRow& row) {
                            log.push_back("audit:" + row.action);
                            rows.push_back(row);
                            if (on_audit)
                                on_audit(row);
                            if (!fail_action.empty() && row.action == fail_action)
                                return false;
                            return audit_ok;
                        },
                        [this] { return fence; },
                        [this] { return leader; },
                        [this] { return stop.load(); },
                        [this] { return clock; },
                        [this](const PreparedRequest& request) {
                            // secure_zero zeroes the bytes and then clears the string, so the
                            // size is 0 and the zeroed bytes are read within the capacity (the
                            // value held "Bearer " and the 18 secret bytes).
                            constexpr std::size_t kHeld = 7 + 18;
                            for (const auto& [name, value] : request.headers) {
                                if (name != "Authorization")
                                    continue;
                                wiped_values.push_back(value.empty() && value.capacity() >= kHeld
                                                           ? std::string(value.data(), kHeld)
                                                           : std::string{"not wiped"});
                            }
                        },
                        &metrics,
                        process_jitter ? JitterFn{} : JitterFn{[](std::int64_t ceiling) {
                            return ceiling;
                        }},
                        interval,
                        workers};
        deps.client_identities = identities;
        sender = std::make_unique<OutboundSender>(std::move(deps));
        sender->seed_metrics();
    }

    RequestRecord record() const {
        const auto* def = catalogue.find("example_api", "create_record");
        const auto* pack = catalogue.find_pack("example_api");
        RequestRecord r;
        r.id = kId;
        r.connection_id = 7;
        r.pack = "example_api";
        r.pack_version = 1;
        r.pack_digest_hex = to_hex(pack->digest());
        r.definition_id = "create_record";
        r.submitter = "alice";
        r.generation = 1;
        r.attempt_no = 1;
        r.attempt_token = kToken;
        r.expires_at_ms = 4'102'444'800'000; // year 2100
        r.state = S::Sending;
        r.variables = *canonical_variable_bytes(*def, {{"title", kTitle}});
        return r;
    }

    /// A claimed request of any shipped definition, on any connection.
    RequestRecord pack_record(const std::string& pack_name, const std::string& definition_id,
                              std::int64_t connection_id = 7) const {
        const auto* def = catalogue.find(pack_name, definition_id);
        const auto* pack = catalogue.find_pack(pack_name);
        RequestRecord r = record();
        r.pack = pack_name;
        r.pack_digest_hex = to_hex(pack->digest());
        r.definition_id = definition_id;
        r.connection_id = connection_id;
        r.variables = *canonical_variable_bytes(*def, {{"title", kTitle}});
        return r;
    }

    /// Another connection that answers for itself: the default one with this id and group.
    void add_connection(std::int64_t id, const std::string& group) {
        Connection c = *backend.conn;
        c.id = id;
        c.spec.slug = "records" + std::to_string(id);
        c.spec.quota_group = group;
        backend.by_id[id] = c;
    }

    /// A claimed request of the definition that writes the request id into its body, at the given
    /// generation (a send again raises it).
    RequestRecord traced_record(std::int32_t generation = 1) const {
        const auto* def = catalogue.find("example_api", "create_traced");
        RequestRecord r = record();
        r.definition_id = "create_traced";
        r.generation = generation;
        r.variables = *canonical_variable_bytes(*def, {{"title", kTitle}});
        return r;
    }

    std::size_t tick() { return sender->tick(); }
    bool logged(const std::string& what) const { return std::ranges::find(log, what) != log.end(); }
    std::size_t index(const std::string& what) const {
        return static_cast<std::size_t>(std::ranges::find(log, what) - log.begin());
    }
    double counter(const char* name, const char* label_key = nullptr, const char* label = nullptr) {
        if (label_key)
            return metrics.counter(name, {{label_key, label}}).value();
        return metrics.counter(name).value();
    }
};

constexpr const char* kRefused = "yuzu_server_outbound_authorization_refused_total";

} // namespace

TEST_CASE("sender: a clean attempt runs in the fixed order and settles delivered",
          "[outbound_sender]") {
    Rig rig;
    CHECK(rig.tick() == 1);
    INFO("metrics at the end of the attempt:\n" << rig.metrics.serialize());
    const std::vector<std::string> expected{"expire",
                                            "reclaim",
                                            "claim",
                                            "open_credential",
                                            "audit:outbound.request.send_intent",
                                            "intent",
                                            "send",
                                            "settle",
                                            "audit:outbound.request.outcome",
                                            "mark",
                                            "claim"};
    CHECK(rig.log == expected);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::Delivered);
    CHECK(rig.backend.settles[0].reason == "delivered");
    CHECK(rig.backend.marked == std::vector<std::int32_t>{1});
    // The flag is cleared for the reason the audit row was built from: the one the settle stored.
    CHECK(rig.backend.marked_reasons == std::vector<std::string>{"delivered"});
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->url.starts_with("https://records.example.com:443/a/b/api/records"));
    CHECK(rig.backend.last_fence->epoch == 77);
    CHECK(rig.backend.last_fence->lock_name == "server_background_leader");
    CHECK(rig.authority.asked == "alice");
    // the local deadline is the send deadline from now
    CHECK(rig.transport.deadline->at == rig.clock + kSendDeadline);
}

namespace {

/// The value of the first header called `name` of a prepared request, or "" when there is none.
std::string header_value(const PreparedRequest& request, std::string_view name) {
    for (const auto& [n, v] : request.headers) {
        if (n == name)
            return v;
    }
    return {};
}

} // namespace

TEST_CASE("sender: the body holds the request id, the same after a send again, while the wire key "
          "changes",
          "[outbound_sender]") {
    const std::string expected_body =
        std::string{R"({"title":")"} + kTitle + R"(","trace":")" + kId + R"("})";
    Rig rig;
    rig.backend.conn->spec.allowed.push_back({"example_api", "create_traced"});
    rig.backend.queue.clear();
    rig.backend.queue.push_back(rig.traced_record(1));
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.sends == 1);
    CHECK(rig.transport.seen->body == expected_body);
    const std::string first_key = header_value(*rig.transport.seen, "Idempotency-Key");
    CHECK_FALSE(first_key.empty());
    // The request id is not the wire key.
    CHECK(first_key != kId);

    // The same request sent again (generation 2): the id stays, the wire key is a new one.
    rig.backend.queue.push_back(rig.traced_record(2));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    CHECK(rig.transport.seen->body == expected_body);
    const std::string second_key = header_value(*rig.transport.seen, "Idempotency-Key");
    CHECK_FALSE(second_key.empty());
    CHECK(second_key != first_key);

    // The id is the audit target as before and appears nowhere else in an audit row; the body
    // text and the title do not reach one; no metric holds it.
    REQUIRE_FALSE(rig.rows.empty());
    for (const auto& row : rig.rows) {
        CHECK(row.target_id == kId);
        const std::string rest = row.principal + "|" + row.correlation_id + "|" + row.action + "|" +
                                 row.result + "|" + row.detail;
        INFO(rest);
        CHECK(rest.find(kId) == std::string::npos);
        CHECK(rest.find("\"trace\"") == std::string::npos); // the body key, not the definition id
        CHECK(rest.find(kTitle) == std::string::npos);
    }
    CHECK(rig.metrics.serialize().find(kId) == std::string::npos);
}

TEST_CASE("sender: a definition without the request id placeholder never sends the id",
          "[outbound_sender]") {
    Rig rig;
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->body == std::string{R"({"title":")"} + kTitle + R"("})");
    CHECK(rig.transport.seen->url.find(kId) == std::string::npos);
    for (const auto& [name, value] : rig.transport.seen->headers)
        CHECK(value.find(kId) == std::string::npos);
}

TEST_CASE("sender: no leadership means nothing is read or written", "[outbound_sender]") {
    Rig rig;
    rig.fence = std::nullopt;
    CHECK(rig.tick() == 0);
    CHECK(rig.log.empty());
    rig.fence = LeaderFence{"server_background_leader", 5};
    rig.backend.is_open = false;
    CHECK(rig.tick() == 0);
    CHECK(rig.log.empty());
}

TEST_CASE("sender: every send-time refusal and hold, in order, with no send and no attempt row",
          "[outbound_sender]") {
    struct Row {
        const char* name;
        std::function<void(Rig&)> arrange;
        bool hold; ///< hold (retry_wait) or denial (dead)
        const char* reason;
        SendRefusal refusal;
    };
    const std::vector<Row> rows{
        {"submitter denied", [](Rig& r) { r.authority.verdict = AuthorityVerdict::Denied; }, false,
         "submitter_not_permitted", SendRefusal::SubmitterNotPermitted},
        {"authority cannot tell", [](Rig& r) { r.authority.verdict = AuthorityVerdict::Unknown; },
         true, "authority_unavailable", SendRefusal::AuthorityUnavailable},
        {"connection removed",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::NotFound); }, false,
         "connection_removed", SendRefusal::ConnectionRemoved},
        {"connection store error is a hold, never a refusal",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::DbError); }, true,
         "store_unavailable", SendRefusal::StoreUnavailable},
        {"connection store unavailable",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::StoreUnavailable); }, true,
         "store_unavailable", SendRefusal::StoreUnavailable},
        {"paused", [](Rig& r) { r.backend.conn->paused = true; }, true, "connection_paused",
         SendRefusal::ConnectionPaused},
        {"definition not allowed",
         [](Rig& r) {
             r.backend.conn->spec.allowed = {{"example_api", "ping"}};
         },
         false, "definition_not_allowed", SendRefusal::DefinitionNotAllowed},
        {"definition no longer shipped",
         [](Rig& r) {
             r.backend.queue[0].definition_id = "gone";
             r.backend.conn->spec.allowed.push_back({"example_api", "gone"});
         },
         false, "definition_not_shipped", SendRefusal::DefinitionNotShipped},
        {"pack digest changed",
         [](Rig& r) { r.backend.queue[0].pack_digest_hex = std::string(64, '0'); }, false,
         "pack_changed", SendRefusal::PackChanged},
        {"row fails the write-time rules", [](Rig& r) { r.backend.conn->spec.host = "10.0.0.1"; },
         false, "connection_invalid", SendRefusal::ConnectionInvalid},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        row.arrange(rig);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.settles.empty());
        const auto& release = rig.backend.releases[0];
        CHECK(release.to == (row.hold ? S::RetryWait : S::Dead));
        CHECK(release.audit_owed == !row.hold);
        if (row.hold)
            CHECK(release.delay == kHeldCheckDelay);
        CHECK(rig.counter(kRefused, "reason",
                          std::string{send_refusal_name(row.refusal)}.c_str()) == 1.0);
        // a denial is audited as denied and then cleared; a hold writes a (throttled) held row and
        // clears nothing
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows[0].action == "outbound.request.authorization_revoked");
        CHECK(rig.rows[0].result == (row.hold ? "held" : "denied"));
        CHECK(rig.backend.marked.size() == (row.hold ? 0U : 1U));
        // A denial clears its flag for the reason its release stored.
        if (!row.hold) {
            REQUIRE(rig.backend.marked_reasons.size() == 1);
            CHECK(rig.backend.marked_reasons[0] == release.reason);
        }
    }
}

TEST_CASE("sender and preview: each refusal of the preview is the refusal the sender gives for the "
          "same row, connection and catalogue, and a good row passes both",
          "[outbound_sender][outbound_preview_parity]") {
    // One row, one connection and one catalogue go to the preview and to the sender. For each
    // check that both have, the refusal is the same one, by name. A check added to one and not to
    // the other, or reordered, fails here.
    struct Row {
        const char* name;
        std::function<void(Rig&)> arrange;
        std::optional<SendRefusal> refusal; ///< empty: both accept
    };
    const std::vector<Row> rows{
        {"a good row", [](Rig&) {}, std::nullopt},
        {"connection removed",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::NotFound); },
         SendRefusal::ConnectionRemoved},
        {"definition not allowed",
         [](Rig& r) {
             r.backend.conn->spec.allowed = {{"example_api", "ping"}};
         },
         SendRefusal::DefinitionNotAllowed},
        {"definition no longer shipped",
         [](Rig& r) {
             r.backend.queue[0].definition_id = "gone";
             r.backend.conn->spec.allowed.push_back({"example_api", "gone"});
         },
         SendRefusal::DefinitionNotShipped},
        {"pack digest changed",
         [](Rig& r) { r.backend.queue[0].pack_digest_hex = std::string(64, '0'); },
         SendRefusal::PackChanged},
        {"connection fails the write-time rules",
         [](Rig& r) { r.backend.conn->spec.host = "10.0.0.1"; }, SendRefusal::ConnectionInvalid},
        {"a required variable missing",
         [](Rig& r) { r.backend.queue[0].variables = std::string{}; }, SendRefusal::RenderFault},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        row.arrange(rig);
        const RequestRecord record = rig.backend.queue[0];
        const Connection* connection = rig.backend.conn ? &*rig.backend.conn : nullptr;
        const auto preview = build_preview(PreviewInput{record, connection, rig.catalogue, false});
        CHECK(rig.tick() == 1);
        if (!row.refusal) {
            CHECK(preview.has_value());
            CHECK(rig.transport.sends == 1);
            CHECK(rig.backend.releases.empty());
            continue;
        }
        REQUIRE_FALSE(preview.has_value());
        const std::string name{send_refusal_name(*row.refusal)};
        CHECK(preview_refusal_name(preview.error()) == name);
        CHECK(rig.transport.sends == 0);
        CHECK(rig.counter(kRefused, "reason", name.c_str()) == 1.0);
    }

    // The one difference by design: a paused connection is a hold for the sender and a state the
    // preview reports, so the replayed request waits and is not refused.
    Rig paused;
    paused.backend.conn->paused = true;
    const RequestRecord record = paused.backend.queue[0];
    const auto preview =
        build_preview(PreviewInput{record, &*paused.backend.conn, paused.catalogue, false});
    REQUIRE(preview.has_value());
    CHECK(preview->paused);
    CHECK(paused.tick() == 1);
    CHECK(paused.transport.sends == 0);
    REQUIRE(paused.backend.releases.size() == 1);
    CHECK(paused.backend.releases[0].to == S::RetryWait);
    CHECK(paused.counter(kRefused, "reason", "connection_paused") == 1.0);
}

TEST_CASE("sender: a federated submitter is denied, dead, with one audit row, and is not sent",
          "[outbound_sender][outbound_submit]") {
    for (const char* who : {"oidc:alice", "saml:bob@corp", "x:", ":y"}) {
        INFO(who);
        Rig rig;
        rig.backend.queue[0].submitter = who;
        // An authority that would permit anyone: the sender does not even ask.
        rig.authority.verdict = AuthorityVerdict::Permitted;
        CHECK(rig.tick() == 1);
        CHECK(rig.authority.asked.empty());
        CHECK(rig.transport.sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        CHECK(rig.backend.credential_opens == 0);
        CHECK(rig.backend.connection_reads == 0);
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].to == S::Dead);
        CHECK(rig.backend.releases[0].reason == "submitter_not_permitted");
        CHECK(rig.backend.releases[0].audit_owed);
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows[0].action == "outbound.request.authorization_revoked");
        CHECK(rig.rows[0].result == "denied");
        CHECK(rig.rows[0].detail.find("reason=submitter_not_permitted") != std::string::npos);
        CHECK(rig.counter(kRefused, "reason", "submitter_not_permitted") == 1.0);
    }
    // A local name is still asked.
    Rig local;
    local.tick();
    CHECK(local.authority.asked == "alice");
}

TEST_CASE(
    "sender: a paused connection's credential is never opened; one snapshot serves every check",
    "[outbound_sender]") {
    Rig paused;
    paused.backend.conn->paused = true;
    paused.tick();
    CHECK(paused.backend.credential_opens == 0);

    Rig rig;
    rig.tick();
    CHECK(rig.backend.connection_reads == 1);
    CHECK(rig.backend.credential_opens == 1);
    CHECK(rig.backend.opened_revision == 4); // the snapshot's revision reached the open
}

TEST_CASE("sender: the credential's own failures: tamper and missing end dead, the rest hold",
          "[outbound_sender]") {
    struct Row {
        ConnectionError error;
        bool hold;
        SendRefusal refusal;
    };
    for (const auto& row : std::vector<Row>{
             {ConnectionError::CredentialMismatch, false, SendRefusal::CredentialMismatch},
             {ConnectionError::CredentialMissing, false, SendRefusal::CredentialMissing},
             {ConnectionError::CredentialUnavailable, true, SendRefusal::CredentialUnavailable},
             {ConnectionError::Changed, true, SendRefusal::ConnectionChanged},
             {ConnectionError::NotFound, false, SendRefusal::ConnectionRemoved},
             {ConnectionError::DbError, true, SendRefusal::StoreUnavailable}}) {
        INFO(connection_error_name(row.error));
        Rig rig;
        rig.backend.credential_error = row.error;
        rig.tick();
        CHECK(rig.transport.sends == 0);
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].to == (row.hold ? S::RetryWait : S::Dead));
        CHECK(rig.counter(kRefused, "reason",
                          std::string{send_refusal_name(row.refusal)}.c_str()) == 1.0);
    }
    // scheme none opens nothing
    Rig none;
    none.backend.conn->spec.auth = AuthScheme::None;
    none.tick();
    CHECK(none.backend.credential_opens == 0);
    CHECK(none.transport.sends == 1);
}

TEST_CASE("sender: a render fault is terminal and names the fault", "[outbound_sender]") {
    Rig rig;
    rig.backend.queue[0].variables = std::string{};
    rig.tick();
    CHECK(rig.transport.sends == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::Dead);
    CHECK(rig.backend.releases[0].reason.starts_with("render_"));
    CHECK(rig.counter(kRefused, "reason", "render_fault") == 1.0);
}

TEST_CASE("sender: an audit failure at the intent sends nothing and holds", "[outbound_sender]") {
    Rig rig;
    rig.fail_action = "outbound.request.send_intent";
    rig.tick();
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("intent"));
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.counter(kRefused, "reason", "audit_unavailable") == 1.0);
}

TEST_CASE("sender: an attempt-insert that fails or refuses sends nothing", "[outbound_sender]") {
    SECTION("zero rows (token, claim or fence refused)") {
        Rig rig;
        rig.backend.intent = false;
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
        CHECK(rig.backend.releases.empty());
    }
    SECTION("a store error") {
        Rig rig;
        rig.backend.intent = std::unexpected(Err::DbError);
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
    }
}

TEST_CASE("sender: the pre-send recheck refuses a send and leaves the claim to expire",
          "[outbound_sender]") {
    SECTION("leadership lost after the intent") {
        Rig rig;
        rig.backend.on_intent = [&] {
            rig.leader = false;
        };
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
        CHECK(rig.logged("intent"));
    }
    SECTION("a stop request after the intent") {
        Rig rig;
        rig.backend.on_intent = [&] {
            rig.stop = true;
        };
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
    }
    SECTION("the local deadline: not enough of the claim is left to finish a send") {
        Rig rig;
        // the latest start is 120 s - 5 s margin - 30 s deadline - 0.5 s drain = 84.5 s
        rig.backend.on_intent = [&] {
            rig.clock += 85s;
        };
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
    }
    SECTION("just inside the window still sends") {
        Rig rig;
        rig.backend.on_intent = [&] {
            rig.clock += 84s;
        };
        rig.tick();
        CHECK(rig.transport.sends == 1);
    }
}

TEST_CASE("sender: a claim with no room for a whole send is held before the intent",
          "[outbound_sender]") {
    SECTION("the room is short before the intent: held, nothing written, nothing sent") {
        Rig rig;
        // the claim time is read before the claim; the clock then moves past the latest start
        // (120 s - 5 s margin - 30 s deadline - 0.5 s drain = 84.5 s)
        rig.backend.on_claim = [&] {
            rig.clock += 85s;
        };
        rig.tick();
        CHECK_FALSE(rig.logged("intent"));
        CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].to == S::RetryWait);
        CHECK(rig.backend.releases[0].reason == "claim_too_short");
        CHECK(rig.backend.releases[0].delay == kHeldCheckDelay);
        CHECK_FALSE(rig.backend.releases[0].audit_owed);
        CHECK(rig.counter(kRefused, "reason", "claim_too_short") == 1.0);
        REQUIRE(rig.rows.size() == 1);
        CHECK(rig.rows[0].action == "outbound.request.authorization_revoked");
        CHECK(rig.rows[0].result == "held");
    }
    SECTION("just inside the limit still sends") {
        Rig rig;
        rig.backend.on_claim = [&] {
            rig.clock += 84s;
        };
        rig.tick();
        CHECK(rig.logged("intent"));
        CHECK(rig.transport.sends == 1);
        CHECK(rig.backend.releases.empty());
        CHECK(rig.counter(kRefused, "reason", "claim_too_short") == 0.0);
    }
}

TEST_CASE("sender: an exception after the intent is ambiguous, never not-sent",
          "[outbound_sender]") {
    Rig rig;
    rig.transport.throws = true;
    CHECK_NOTHROW(rig.tick());
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
    CHECK(rig.backend.settles[0].reason == "sender_exception");
    CHECK(rig.backend.releases.empty());
}

namespace {

using C = ContractOutcome;
using T = SendOutcome;
const JitterFn kCeiling = [](std::int64_t ceiling) {
    return ceiling;
};

ResultInput input(C outcome, T transport, int attempt = 1) {
    ResultInput in;
    in.outcome = outcome;
    in.transport = transport;
    in.attempt_no = attempt;
    return in;
}

RetryAfter stated(std::chrono::seconds delay, bool beyond = false) {
    return RetryAfter{delay, 100s, beyond};
}

} // namespace

TEST_CASE("sender: the result table, row by row", "[outbound_sender]") {
    const auto check = [](const ResultInput& in, S state, std::string_view reason,
                          std::chrono::seconds delay) {
        INFO(static_cast<int>(in.outcome) << "/" << static_cast<int>(in.transport));
        const auto mapped = map_result(in, kCeiling);
        CHECK(mapped.spec.to == state);
        CHECK(mapped.spec.reason == reason);
        CHECK(mapped.spec.delay == delay);
        CHECK_FALSE(mapped.spec.result.empty());
        CHECK(mapped.spec.result.size() <= 64);
        return mapped;
    };
    check(input(C::Delivered, T::Definite), S::Delivered, "delivered", 0s);
    check(input(C::Rejected, T::Definite), S::Dead, "rejected_by_vendor", 0s);
    // The credential was refused: the request waits, it does not die (and the connection waits).
    const auto auth =
        check(input(C::AuthFailed, T::Definite), S::RetryWait, "auth_failed", kAuthHold);
    CHECK(auth.pacer_hold == kAuthHold);
    CHECK(auth.group_hold == 0s); // a refused credential belongs to one connection
    CHECK_FALSE(auth.throttled);
    // Nothing reached the vendor, or the vendor says nothing happened: backoff.
    check(input(C::NoEffect, T::NotSent, 1), S::RetryWait, "not_sent", kBackoffBase);
    check(input(C::NoEffect, T::Definite, 1), S::RetryWait, "no_effect", kBackoffBase);
    check(input(C::NoEffect, T::NotSent, 3), S::RetryWait, "not_sent", kBackoffBase * 4);
    check(input(C::NoEffect, T::NotSent, 40), S::RetryWait, "not_sent", kBackoffCap);
    check(input(C::ReadFailed, T::NotSent), S::RetryWait, "read_failed", kBackoffBase);
    check(input(C::ReadFailed, T::Ambiguous), S::RetryWait, "read_failed", kBackoffBase);
    // Every ambiguous answer waits in needs_resolution and is never repeated by the table; the
    // check of a class C mutation is opened by the sender's settle, not here.
    check(input(C::Ambiguous, T::Ambiguous), S::NeedsResolution, "ambiguous_send", 0s);
    check(input(C::Ambiguous, T::Definite), S::NeedsResolution, "ambiguous_send", 0s);
    check(input(C::kCount, T::Definite), S::NeedsResolution, "ambiguous_send", 0s);
    check(input(static_cast<C>(250), T::Definite), S::NeedsResolution, "ambiguous_send", 0s);
    // A success whose reference could not be read is delivered, flagged.
    check(input(C::EffectAssumed, T::EffectAssumed), S::Delivered, "delivered_reference_unknown",
          0s);
    check(input(C::EffectAssumed, T::Definite), S::Delivered, "delivered_reference_unknown", 0s);
    // A started job is never delivered: the server does not poll, so it is an unclear send. It
    // holds neither the connection nor the quota group.
    const auto job =
        check(input(C::JobStarted, T::Definite), S::NeedsResolution, "ambiguous_send", 0s);
    CHECK(job.pacer_hold == 0s);
    CHECK(job.group_hold == 0s);
    CHECK_FALSE(job.throttled);
    CHECK_FALSE(job.spec.external_ref.has_value());
    CHECK(job.spec.probe == ProbeStep::None);
}

TEST_CASE("sender: the attempt's result text names what happened", "[outbound_sender]") {
    CHECK(map_result(input(C::ReadFailed, T::Ambiguous), kCeiling).spec.result == "read_failed");
    CHECK(map_result(input(C::NoEffect, T::NotSent), kCeiling).spec.result == "not_sent");
    CHECK(map_result(input(C::NoEffect, T::Definite), kCeiling).spec.result == "no_effect");
    CHECK(map_result(input(C::AuthFailed, T::Definite), kCeiling).spec.result == "auth_failed");
    CHECK(map_result(input(C::Throttled, T::Definite), kCeiling).spec.result == "throttled");
    // The texts that ask for a vendor search leave it out only for an absent or `not_sent` outcome,
    // so the two ways a vendor's answer ends a request dead must store another value.
    CHECK(map_result(input(C::Rejected, T::Definite), kCeiling).spec.result == "rejected");
    auto ended = input(C::Throttled, T::Definite);
    ended.expired = true;
    CHECK(map_result(ended, kCeiling).spec.to == S::Dead);
    CHECK(map_result(ended, kCeiling).spec.result == "throttled");
    CHECK(map_result(input(C::EffectAssumed, T::EffectAssumed), kCeiling).spec.result ==
          "delivered_reference_unknown");
    CHECK(map_result(input(C::JobStarted, T::Definite), kCeiling).spec.result == "ambiguous");
}

TEST_CASE("sender: a throttle waits the larger of the backoff and Retry-After, and holds the quota "
          "group for it",
          "[outbound_sender]") {
    auto in = input(C::Throttled, T::Definite, 2);
    // No header: the backoff of attempt 2, and the quota group waits the same. The connection's own
    // pacer hold is for a refused credential only.
    auto mapped = map_result(in, kCeiling);
    CHECK(mapped.spec.to == S::RetryWait);
    CHECK(mapped.spec.reason == "throttled");
    CHECK(mapped.spec.delay == kBackoffBase * 2);
    CHECK(mapped.group_hold == kBackoffBase * 2);
    CHECK(mapped.pacer_hold == 0s);
    CHECK(mapped.throttled);
    // A header above the backoff is the floor.
    in.retry_after = stated(300s);
    mapped = map_result(in, kCeiling);
    CHECK(mapped.spec.delay == 300s);
    CHECK(mapped.group_hold == 300s);
    // A header below the backoff does not lower it.
    in.retry_after = stated(2s);
    mapped = map_result(in, kCeiling);
    CHECK(mapped.spec.delay == kBackoffBase * 2);
    // A Retry-After on a no-effect answer is read as a throttle.
    auto noeffect = input(C::NoEffect, T::Definite);
    noeffect.retry_after = stated(120s);
    mapped = map_result(noeffect, kCeiling);
    CHECK(mapped.spec.reason == "throttled");
    CHECK(mapped.spec.delay == 120s);
    CHECK(mapped.throttled);
    // A Retry-After on a delivered or refused answer changes nothing.
    auto delivered = input(C::Delivered, T::Definite);
    delivered.retry_after = stated(120s);
    CHECK(map_result(delivered, kCeiling).spec.to == S::Delivered);
    CHECK(map_result(delivered, kCeiling).pacer_hold == 0s);
    CHECK(map_result(delivered, kCeiling).group_hold == 0s);
}

TEST_CASE("sender: a wait beyond the request's life, or a throttle after its expiry, ends dead",
          "[outbound_sender]") {
    auto in = input(C::Throttled, T::Definite);
    in.retry_after = stated(400000s, true);
    auto mapped = map_result(in, kCeiling);
    CHECK(mapped.spec.to == S::Dead);
    CHECK(mapped.spec.reason == "throttle_beyond_horizon");
    CHECK(mapped.spec.delay == 0s);
    CHECK(mapped.throttled);
    // The request itself ends; the quota group still waits the larger of the backoff and the
    // vendor's stated time, capped at the 72 hour horizon, so the other queued requests respect it.
    CHECK(mapped.group_hold == kRetryAfterHorizonCap);
    CHECK(mapped.pacer_hold == 0s);
    in.retry_after = stated(7200s, true);
    CHECK(map_result(in, kCeiling).group_hold == 7200s);
    // At or past the request's own expiry the reader states delay 0, so the sender decides.
    auto expired = input(C::Throttled, T::Definite);
    expired.expired = true;
    expired.retry_after = RetryAfter{0s, 0s, false};
    mapped = map_result(expired, kCeiling);
    CHECK(mapped.spec.to == S::Dead);
    CHECK(mapped.spec.reason == "throttle_beyond_horizon");
    expired.retry_after.reset(); // a throttle with no header, after expiry
    CHECK(map_result(expired, kCeiling).spec.reason == "throttle_beyond_horizon");
    // A no-effect answer after expiry with no throttle is not ended here (expire_due does that).
    auto plain = input(C::NoEffect, T::NotSent);
    plain.expired = true;
    CHECK(map_result(plain, kCeiling).spec.to == S::RetryWait);
}

TEST_CASE("sender: the reference is stored on delivery and bounded", "[outbound_sender]") {
    auto in = input(C::Delivered, T::Definite);
    in.reference = "rec-1";
    auto mapped = map_result(in, kCeiling);
    REQUIRE(mapped.spec.external_ref.has_value());
    CHECK(*mapped.spec.external_ref == "rec-1");
    // Over the bound it is not stored; the delivery stands.
    in.reference = std::string(kMaxExternalRefBytes + 1, 'x');
    mapped = map_result(in, kCeiling);
    CHECK(mapped.spec.to == S::Delivered);
    CHECK_FALSE(mapped.spec.external_ref.has_value());
    in.reference = std::string(kMaxExternalRefBytes, 'x');
    CHECK(map_result(in, kCeiling).spec.external_ref.has_value());
    // No other answer carries one.
    auto nope = input(C::Rejected, T::Definite);
    nope.reference = "rec-2";
    CHECK_FALSE(map_result(nope, kCeiling).spec.external_ref.has_value());
    auto assumed = input(C::EffectAssumed, T::Definite);
    assumed.reference = "rec-3";
    CHECK_FALSE(map_result(assumed, kCeiling).spec.external_ref.has_value());
}

TEST_CASE("sender: the table applies end to end for a definite answer", "[outbound_sender]") {
    SECTION("201 with the id is delivered, and the id is kept") {
        Rig rig;
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::Delivered);
        CHECK(rig.backend.settles.at(0).external_ref == std::optional<std::string>{"abc"});
    }
    SECTION("400 is dead") {
        Rig rig;
        rig.transport.result = definite(400, "{}");
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::Dead);
        CHECK(rig.backend.settles.at(0).reason == "rejected_by_vendor");
    }
    SECTION("401 holds the request and the connection, and does not end it") {
        Rig rig;
        rig.backend.queue.push_back(rig.record());
        rig.transport.result = definite(401, "{}");
        CHECK(rig.tick() == 2);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::RetryWait);
        CHECK(rig.backend.settles[0].reason == "auth_failed");
        CHECK(rig.backend.settles[0].delay == kAuthHold);
        // The second request of the same connection was given back unsent, for the same time.
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].reason == "paced");
        CHECK(rig.backend.releases[0].delay == kAuthHold);
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "auth_failed") == 1.0);
    }
    SECTION("429 with Retry-After waits at least that, and holds the quota group") {
        Rig rig;
        rig.backend.queue.push_back(rig.record());
        rig.transport.result = definite(429, "{}");
        rig.transport.result.core.response_headers = {{"Retry-After", "120"}};
        CHECK(rig.tick() == 2);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::RetryWait);
        CHECK(rig.backend.settles[0].reason == "throttled");
        CHECK(rig.backend.settles[0].delay == 120s);
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].reason == "paced");
        CHECK(rig.backend.releases[0].delay == 120s);
        CHECK(rig.counter("yuzu_server_outbound_throttled_total") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "throttled") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_throttle_beyond_horizon_total") == 0.0);
        // The second request was given back by the quota group, not by the pacer.
        CHECK(rig.counter("yuzu_server_outbound_quota_deferred_total", "reason", "group_held") ==
              1.0);
        CHECK(rig.counter("yuzu_server_outbound_quota_group_holds_total") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_paced_total") == 0.0);
    }
    SECTION("429 with no header waits the backoff") {
        Rig rig;
        rig.transport.result = definite(429, "{}");
        rig.tick();
        CHECK(rig.backend.settles.at(0).reason == "throttled");
        CHECK(rig.backend.settles.at(0).delay == kBackoffBase);
    }
    SECTION("429 with a wait beyond the request's life ends dead; the quota group still waits") {
        Rig rig;
        rig.backend.queue.push_back(rig.record());
        rig.transport.result = definite(429, "{}");
        rig.transport.result.core.response_headers = {{"Retry-After", "400000"}};
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::Dead);
        CHECK(rig.backend.settles[0].reason == "throttle_beyond_horizon");
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].delay == kRetryAfterHorizonCap);
        CHECK(rig.counter("yuzu_server_outbound_throttle_beyond_horizon_total") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_throttled_total") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_quota_deferred_total", "reason", "group_held") ==
              1.0);
    }
    SECTION("429 after the request's own expiry ends dead") {
        Rig rig;
        rig.backend.queue.front().expires_at_ms = 1000; // long past
        rig.transport.result = definite(429, "{}");
        rig.transport.result.core.response_headers = {{"Retry-After", "30"}};
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::Dead);
        CHECK(rig.backend.settles.at(0).reason == "throttle_beyond_horizon");
    }
    SECTION("429 with no header after the request's own expiry ends dead") {
        // Nothing but the expiry says so here: there is no stated wait to be beyond the horizon.
        Rig rig;
        rig.backend.queue.front().expires_at_ms = 1000; // long past
        rig.transport.result = definite(429, "{}");
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::Dead);
        CHECK(rig.backend.settles.at(0).reason == "throttle_beyond_horizon");
    }
    SECTION("nothing was sent") {
        Rig rig;
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::DestinationRefused;
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::RetryWait);
        CHECK(rig.backend.settles.at(0).reason == "not_sent");
        CHECK(rig.backend.settles.at(0).delay == kBackoffBase);
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "not_sent") == 1.0);
    }
    SECTION("the backoff grows with the attempt number") {
        Rig rig;
        rig.backend.queue.front().attempt_no = 4;
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::DestinationRefused;
        rig.tick();
        CHECK(rig.backend.settles.at(0).delay == kBackoffBase * 8);
    }
    SECTION("the response was lost after the request (class A: handled as class D)") {
        Rig rig;
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::Ambiguous;
        rig.transport.result.core.reason = OutcomeReason::DeadlineExceeded;
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::NeedsResolution);
        CHECK(rig.backend.settles.at(0).reason == "ambiguous_send");
        CHECK(rig.transport.sends == 1);
    }
    SECTION("a 503 is ambiguous and waits for an operator") {
        Rig rig;
        rig.transport.result = definite(503, "{}");
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::NeedsResolution);
        CHECK(rig.backend.settles.at(0).reason == "ambiguous_send");
    }
    SECTION("a 2xx answer that did not finish is delivered, flagged") {
        Rig rig;
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::EffectAssumed;
        rig.transport.result.core.reason = OutcomeReason::SuccessTruncated;
        rig.tick();
        CHECK(rig.backend.settles.at(0).to == S::Delivered);
        CHECK(rig.backend.settles.at(0).reason == "delivered_reference_unknown");
        CHECK_FALSE(rig.backend.settles.at(0).external_ref.has_value());
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[1].action == "outbound.request.outcome");
        CHECK(rig.rows[1].result == "recorded"); // flagged, not a clean success
        CHECK(rig.rows[1].detail.find("has_ref=false") != std::string::npos);
    }
    SECTION("a 201 whose reference cannot be read is delivered, flagged") {
        Rig rig;
        rig.transport.result = definite(201, "{}");
        rig.tick();
        // The rule needs /id; without it the 201 is an assumed effect, and no reference exists.
        CHECK(rig.backend.settles.at(0).to == S::Delivered);
        CHECK(rig.backend.settles.at(0).reason == "delivered_reference_unknown");
    }
}

TEST_CASE("sender: the reference never reaches an audit row, a log line or a metric label",
          "[outbound_sender][security]") {
    Rig rig;
    rig.transport.result = definite(201, R"({"id":"REF-VALUE-XYZ"})");
    rig.tick();
    REQUIRE(rig.backend.settles.at(0).external_ref.has_value());
    CHECK(*rig.backend.settles[0].external_ref == "REF-VALUE-XYZ");
    REQUIRE(rig.rows.size() == 2);
    for (const auto& row : rig.rows) {
        const std::string all = row.principal + row.correlation_id + row.action + row.result +
                                row.target_id + row.detail;
        CHECK(all.find("REF-VALUE-XYZ") == std::string::npos);
    }
    CHECK(rig.rows[1].detail.find("has_ref=true") != std::string::npos);
    CHECK(rig.rows[1].detail.find("reason=delivered") != std::string::npos);
    CHECK(rig.metrics.serialize().find("REF-VALUE-XYZ") == std::string::npos);
}

TEST_CASE("sender: a stale settle changes no retry counter and holds nothing",
          "[outbound_sender]") {
    Rig rig;
    rig.backend.settle_result = false;
    rig.transport.result = definite(429, "{}");
    rig.transport.result.core.response_headers = {{"Retry-After", "30"}};
    rig.tick();
    CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "throttled") == 0.0);
    CHECK(rig.counter("yuzu_server_outbound_throttled_total") == 0.0);
    CHECK(rig.backend.late.size() == 1);
    CHECK(rig.backend.marked.empty());
}

TEST_CASE("sender: a connection inside its minimum interval gets the claim back unsent",
          "[outbound_sender][outbound_pacer]") {
    Rig rig{250ms};
    rig.backend.queue.push_back(rig.record());
    auto other = rig.record();
    other.connection_id = 8; // another connection is not spaced by the first
    rig.backend.queue.push_back(other);
    CHECK(rig.tick() == 3);
    CHECK(rig.transport.sends == 2);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].delay == 1s); // 250 ms rounded up to a whole second
    CHECK_FALSE(rig.backend.releases[0].audit_owed);
    // No intent and no audit row for the paced request; the counter says so.
    CHECK(std::ranges::count(rig.log, "intent") == 2);
    CHECK(std::ranges::count(rig.log, "audit:outbound.request.send_intent") == 2);
    CHECK(rig.counter("yuzu_server_outbound_paced_total") == 1.0);
    // Time passes: the connection is free again.
    rig.clock += 300ms;
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 3);
}

TEST_CASE("sender: a paced claim whose release fails is left to expire, and is not sent",
          "[outbound_sender][outbound_pacer]") {
    Rig rig{250ms};
    rig.backend.queue.push_back(rig.record());
    rig.backend.release_result = std::unexpected(Err::DbError);
    rig.tick();
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.settles.size() == 1);
    CHECK(rig.backend.releases.size() == 1);
}

namespace {

constexpr const char* kDeferred = "yuzu_server_outbound_quota_deferred_total";
constexpr const char* kObservations = "yuzu_server_outbound_quota_observations_total";
constexpr const char* kGroupHolds = "yuzu_server_outbound_quota_group_holds_total";

/// Whole seconds since the epoch, now, as text plus `ahead`: what a vendor's reset header holds.
std::string epoch_in(std::chrono::seconds ahead) {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch());
    return std::to_string((now + ahead).count());
}

/// An HTTP date (IMF-fixdate) `ahead` from now.
std::string http_date_in(std::chrono::seconds ahead) {
    const std::time_t at =
        std::chrono::system_clock::to_time_t(std::chrono::system_clock::now() + ahead);
    std::tm parts{};
    gmtime_r(&at, &parts);
    char text[64];
    std::strftime(text, sizeof text, "%a, %d %b %Y %H:%M:%S GMT", &parts);
    return text;
}

/// A definite answer of a pack that declares its budget: the count left, a window end `reset_in`
/// from now, and a limit of 10.
SendResult budget_answer(int status, const std::string& remaining, std::chrono::seconds reset_in) {
    SendResult r = definite(status, status == 201 ? R"({"id":"abc"})" : "{}");
    r.core.response_headers = {{"X-RateLimit-Limit", "10"},
                               {"X-RateLimit-Remaining", remaining},
                               {"X-RateLimit-Reset", epoch_in(reset_in)}};
    return r;
}

/// A send the vendor never answered inside the 30 s deadline.
SendResult deadline_exceeded() {
    SendResult r;
    r.core.outcome = SendOutcome::Ambiguous;
    r.core.reason = OutcomeReason::DeadlineExceeded;
    return r;
}

/// A send that was cut before a byte was written.
SendResult deadline_during_connect() {
    SendResult r;
    r.core.outcome = SendOutcome::NotSent;
    r.core.reason = OutcomeReason::DeadlineDuringConnect;
    return r;
}

/// The delay of the last release.
std::chrono::seconds last_release_delay(const Rig& rig) {
    return rig.backend.releases.back().delay;
}

} // namespace

TEST_CASE("sender: a used-up budget gives the next claim back unsent, before any credential work",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.queue = {rig.pack_record("budget_api", "create_record"),
                         rig.pack_record("budget_api", "create_record")};
    rig.transport.result = budget_answer(201, "0", 120s);
    CHECK(rig.tick() == 2);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK_FALSE(rig.backend.releases[0].audit_owed);
    // The window ends about 120 s from now (the epoch is read against the whole second).
    CHECK(rig.backend.releases[0].delay >= 118s);
    CHECK(rig.backend.releases[0].delay <= 121s);
    CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 1.0);
    CHECK(rig.counter(kDeferred, "reason", "group_held") == 0.0);
    CHECK(rig.counter("yuzu_server_outbound_paced_total") == 0.0);
    CHECK(rig.counter(kObservations, "result", "budget") == 1.0);
    // No credential opened, no intent, no audit row for the deferral: only the first send's two.
    CHECK(rig.backend.credential_opens == 1);
    CHECK(std::ranges::count(rig.log, "intent") == 1);
    CHECK(rig.rows.size() == 2);
    // The window ends: the next claim learns the new one and sends.
    rig.clock += 121s;
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
}

TEST_CASE("sender: until the first answer of a declared pack one send is in flight, the rest wait",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.backend.queue = {rig.pack_record("budget_api", "create_record", 7)};
    int calls = 0;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        // Inside the first send (no answer yet) another connection of the group is claimed.
        if (++calls == 1) {
            rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record", 8));
            (void)rig.sender->work();
        }
        return budget_answer(201, "5", 600s);
    };
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1); // the second claim was not sent
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK(rig.backend.releases[0].delay == 1s);
    CHECK(rig.counter(kDeferred, "reason", "learning") == 1.0);
    // After the answer the group has a budget, and the next claim sends.
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record", 8));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    CHECK(rig.counter(kDeferred, "reason", "learning") == 1.0);
}

TEST_CASE("sender: an answer with no budget header lifts the restriction",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.backend.queue = {rig.pack_record("budget_api", "create_record", 7)};
    CHECK(rig.tick() == 1); // a 201 with no budget header
    CHECK(rig.counter(kObservations, "result", "none") == 1.0);
    int calls = 0;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        if (++calls == 1) {
            rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record", 8));
            (void)rig.sender->work();
        }
        return definite(201);
    };
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record", 7));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 3); // the nested claim was sent, not made to wait
    CHECK(rig.counter(kDeferred, "reason", "learning") == 0.0);
    CHECK(rig.backend.releases.empty());
}

TEST_CASE(
    "sender: a send that may have reached the vendor keeps its unit, one that did not gives it "
    "back",
    "[outbound_sender][quota]") {
    SECTION("an ambiguous send keeps the unit") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(201, "1", 600s); // one unit left
        CHECK(rig.tick() == 1);
        rig.transport.result = deadline_exceeded();
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 2);
        // The unit is spent: the next claim waits for the window.
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 2);
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 1.0);
    }
    SECTION("a send that was not made gives the unit back") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(201, "1", 600s);
        CHECK(rig.tick() == 1);
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::DestinationRefused;
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        rig.transport.result = definite(201);
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 3);
        CHECK(rig.backend.releases.empty());
        CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 0.0);
    }
}

TEST_CASE("sender: a budget header that cannot be read is ignored and does not lift the budget",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    rig.transport.result = budget_answer(201, "1", 600s); // one unit left
    CHECK(rig.tick() == 1);
    rig.transport.result = definite(201);
    rig.transport.result.core.response_headers = {{"X-RateLimit-Remaining", "not a number"}};
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    CHECK(rig.tick() == 1); // the last unit is used, and its answer cannot be read
    CHECK(rig.counter(kObservations, "result", "unreadable") == 1.0);
    // What was learned stands: the window has no unit left, so the next claim waits for it.
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 1.0);
}

TEST_CASE("sender: a throttle on one connection holds every connection of its group, and only "
          "that group",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.add_connection(9, "h");
    rig.add_connection(10, ""); // alone: its own group
    rig.backend.queue = {rig.record()};
    rig.transport.result = definite(429, "{}");
    rig.transport.result.core.response_headers = {{"Retry-After", "120"}};
    CHECK(rig.tick() == 1);
    CHECK(rig.counter(kGroupHolds) == 1.0);
    CHECK(rig.counter(kDeferred, "reason", "group_held") == 0.0);

    rig.transport.result = definite(201);
    const auto queue = [&](std::int64_t connection) {
        rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", connection));
    };
    queue(8);  // the same group: waits
    queue(9);  // another group: sends
    queue(10); // no group: sends
    queue(7);  // the throttled connection itself: waits
    CHECK(rig.tick() == 4);
    CHECK(rig.transport.sends == 3);
    REQUIRE(rig.backend.releases.size() == 2);
    for (const auto& release : rig.backend.releases) {
        CHECK(release.reason == "paced");
        CHECK(release.delay == 120s);
        CHECK_FALSE(release.audit_owed);
    }
    CHECK(rig.counter(kDeferred, "reason", "group_held") == 2.0);
    CHECK(rig.counter("yuzu_server_outbound_paced_total") == 0.0);
    // No audit row for a deferral: each of the three sends wrote its two rows.
    CHECK(rig.rows.size() == 6);
    // The hold ends after the wait the throttled request got (120 s).
    rig.clock += 121s;
    queue(8);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 4);
}

TEST_CASE("sender: a throttle on a connection with no group holds that connection only",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.add_connection(8, "");
    rig.backend.queue = {rig.record()};
    rig.transport.result = definite(429, "{}");
    rig.transport.result.core.response_headers = {{"Retry-After", "60"}};
    CHECK(rig.tick() == 1);
    // The other connection (no group of its own, no shared one) is not held.
    rig.transport.result = definite(201);
    rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", 8));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    // The throttled connection is.
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].delay == 60s);
}

TEST_CASE("sender: a connection whose quota group is held is not claimed, and is claimed again "
          "when the hold ends",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.honour_exclusion = true;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.add_connection(9, "h");
    const auto queue = [&](std::int64_t connection) {
        return rig.pack_record("example_api", "create_record", connection);
    };
    // Each connection is attempted once, so the sender knows which group it is in.
    rig.backend.queue = {queue(8), queue(9)};
    CHECK(rig.tick() == 2);
    CHECK(rig.backend.excluded_seen.empty());
    // A throttle on connection 7 holds the group of 7 and 8 for 120 s.
    rig.transport.result = definite(429, "{}");
    rig.transport.result.core.response_headers = {{"Retry-After", "120"}};
    rig.backend.queue = {rig.record()};
    CHECK(rig.tick() == 1);
    // Queued behind the hold: both connections of the group, and one of another group.
    rig.transport.result = definite(201);
    rig.backend.queue = {queue(8), rig.record(), queue(9)};
    rig.backend.claimed.clear();
    CHECK(rig.tick() == 1);
    CHECK(rig.backend.claimed == std::vector<std::int64_t>{9});
    CHECK(rig.backend.excluded_seen == std::vector<std::int64_t>{7, 8});
    // The held ones were neither claimed nor given back: their rows are untouched.
    REQUIRE(rig.backend.queue.size() == 2);
    for (const auto& waiting : rig.backend.queue)
        CHECK(waiting.attempt_no == 1);
    CHECK(rig.backend.releases.empty());
    CHECK(rig.counter(kDeferred, "reason", "group_held") == 0.0);
    // When the hold ends the set is empty again and both are sent.
    rig.clock += 121s;
    CHECK(rig.tick() == 2);
    CHECK(rig.backend.queue.empty());
    CHECK(rig.backend.excluded_seen.empty());
    CHECK(rig.backend.releases.empty());
}

TEST_CASE("sender: the table of connection groups is bounded", "[outbound_sender][quota]") {
    ConnectionGroups groups;
    for (std::int64_t id = 1;
         id <= static_cast<std::int64_t>(ConnectionGroups::kMaxConnections) + 10; ++id)
        groups.note(id, "g");
    CHECK(groups.tracked() == ConnectionGroups::kMaxConnections);
    groups.note(1, "h"); // a tracked connection can still change group
    OutboundQuotaGroups quota;
    const auto t0 = std::chrono::steady_clock::now();
    quota.hold_group("h", 60s, t0);
    CHECK(groups.held(quota, t0) == std::vector<std::int64_t>{1});
    CHECK(groups.held(quota, t0 + 61s).empty());
}

TEST_CASE("sender: a refused credential holds its connection and does not hold the group",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.backend.queue = {rig.record()};
    rig.transport.result = definite(401, "{}");
    CHECK(rig.tick() == 1);
    rig.transport.result = definite(201);
    rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", 8));
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 2);
    CHECK(rig.transport.sends == 2); // connection 8 sent, connection 7 waited
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].delay == kAuthHold);
    CHECK(rig.counter("yuzu_server_outbound_paced_total") == 1.0);
    CHECK(rig.counter(kDeferred, "reason", "group_held") == 0.0);
    CHECK(rig.counter(kGroupHolds) == 0.0);
}

TEST_CASE("sender: a shorter throttle answer never shortens a group hold",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.backend.queue = {rig.record()};
    int calls = 0;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        SendResult r = definite(429, "{}");
        if (++calls == 1) {
            // Inside this send, the other connection of the group is answered first and asks for
            // 600 s; this one then answers with 60 s.
            rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", 8));
            (void)rig.sender->work();
            r.core.response_headers = {{"Retry-After", "60"}};
        } else {
            r.core.response_headers = {{"Retry-After", "600"}};
        }
        return r;
    };
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    REQUIRE(rig.backend.settles.size() == 2);
    CHECK(rig.counter(kGroupHolds) == 2.0);
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
    CHECK(last_release_delay(rig) == 600s);
}

TEST_CASE("sender: a reset header with no Retry-After delays a throttle by the time it gives",
          "[outbound_sender][quota]") {
    // Pack A declares its headers: a 429 with the count left at 0 and a reset time, no Retry-After.
    Rig a;
    a.backend.queue = {a.pack_record("budget_api", "create_record")};
    a.transport.result = budget_answer(201, "2", 300s);
    CHECK(a.tick() == 1);
    a.transport.result = budget_answer(429, "0", 300s);
    a.backend.queue.push_back(a.pack_record("budget_api", "create_record"));
    CHECK(a.tick() == 1);
    REQUIRE(a.backend.settles.size() == 2);
    CHECK(a.backend.settles[1].to == S::RetryWait);
    CHECK(a.backend.settles[1].reason == "throttled");
    const auto delay_a = a.backend.settles[1].delay;
    CHECK(delay_a >= 298s);
    CHECK(delay_a <= 301s);
    a.backend.queue.push_back(a.pack_record("budget_api", "create_record"));
    CHECK(a.tick() == 1);
    CHECK(a.transport.sends == 2); // the group is held
    CHECK(last_release_delay(a) >= 298s);
    CHECK(last_release_delay(a) <= 301s);

    // Pack B declares nothing: a 429 with Retry-After as an HTTP date.
    Rig b;
    b.transport.result = definite(429, "{}");
    b.transport.result.core.response_headers = {{"Retry-After", http_date_in(300s)}};
    CHECK(b.tick() == 1);
    REQUIRE(b.backend.settles.size() == 1);
    CHECK(b.backend.settles[0].reason == "throttled");
    const auto delay_b = b.backend.settles[0].delay;
    CHECK(delay_b >= 298s);
    CHECK(delay_b <= 301s);
    b.backend.queue.push_back(b.record());
    CHECK(b.tick() == 1);
    CHECK(b.transport.sends == 1);
    CHECK(last_release_delay(b) >= 298s);
    CHECK(last_release_delay(b) <= 301s);
    // The same code ran for both: the same wait, to within the clock's second.
    CHECK(delay_a - delay_b <= 3s);
    CHECK(delay_b - delay_a <= 3s);
    // Neither answer gave a pack that declares nothing a budget to learn.
    CHECK(b.counter(kObservations, "result", "budget") == 0.0);
    CHECK(b.counter(kObservations, "result", "none") == 0.0);
    CHECK(b.counter(kObservations, "result", "unreadable") == 0.0);
}

TEST_CASE("sender: a Retry-After on the answer wins over the reset header",
          "[outbound_sender][quota]") {
    Rig rig;
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    rig.transport.result = budget_answer(429, "0", 900s);
    rig.transport.result.core.response_headers.emplace_back("Retry-After", "100");
    CHECK(rig.tick() == 1);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].delay == 100s);
}

TEST_CASE("sender: a reset header further away than 72 hours ends the request as Retry-After does",
          "[outbound_sender][quota]") {
    // The request lives to the year 2100, so only the stated wait can end it.
    SECTION("a reset 80 hours away ends dead; the group still waits 72 hours") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(429, "0", std::chrono::hours{80});
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::Dead);
        CHECK(rig.backend.settles[0].reason == "throttle_beyond_horizon");
        CHECK(rig.counter("yuzu_server_outbound_throttle_beyond_horizon_total") == 1.0);
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 1); // the group is held
        CHECK(last_release_delay(rig) == kRetryAfterHorizonCap);
    }
    SECTION("a Retry-After of the same time ends dead the same way") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(429, "0", std::chrono::hours{80});
        rig.transport.result.core.response_headers.emplace_back("Retry-After", "288000");
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::Dead);
        CHECK(rig.backend.settles[0].reason == "throttle_beyond_horizon");
    }
    SECTION("a reset 70 hours away waits for it and is never retried earlier") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(429, "0", std::chrono::hours{70});
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::RetryWait);
        CHECK(rig.backend.settles[0].reason == "throttled");
        CHECK(rig.backend.settles[0].delay >= std::chrono::hours{70} - 3s);
        CHECK(rig.backend.settles[0].delay <= std::chrono::hours{70} + 3s);
    }
}

TEST_CASE("sender: a budget kept per definition does not stop the pack's other definitions",
          "[outbound_sender][quota]") {
    const auto other_definition_sends = [](const char* pack) {
        Rig rig;
        rig.backend.queue = {rig.pack_record(pack, "create_record")};
        rig.transport.result = budget_answer(201, "0", 600s);
        rig.tick();
        rig.backend.queue.push_back(rig.pack_record(pack, "create_other"));
        rig.transport.result = definite(201);
        rig.tick();
        return rig.transport.sends == 2;
    };
    CHECK_FALSE(other_definition_sends("budget_api")); // one budget for the group
    CHECK(other_definition_sends("budget_def_api"));   // one budget per definition
}

TEST_CASE("sender: the budget headers are counted, and their text reaches no log, audit row or "
          "metric",
          "[outbound_sender][quota][security]") {
    std::ostringstream log;
    auto logger = std::make_shared<spdlog::logger>(
        "outbound_sender_quota_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
    logger->set_level(spdlog::level::trace);
    const auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    Rig rig;
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    // A duplicated count and a garbled reset: unreadable, ignored, never repeated anywhere.
    rig.transport.result = definite(201);
    rig.transport.result.core.response_headers = {{"X-RateLimit-Remaining", kVendorText},
                                                  {"x-ratelimit-remaining", "3"},
                                                  {"X-RateLimit-Reset", kVendorText}};
    rig.tick();
    // No declared header at all.
    rig.transport.result = definite(201);
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    rig.tick();
    // A readable budget.
    rig.transport.result = budget_answer(201, "7", 600s);
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    rig.tick();
    spdlog::set_default_logger(previous);
    logger->flush();
    CHECK(rig.counter(kObservations, "result", "unreadable") == 1.0);
    CHECK(rig.counter(kObservations, "result", "none") == 1.0);
    CHECK(rig.counter(kObservations, "result", "budget") == 1.0);
    std::string text = log.str() + rig.metrics.serialize();
    for (const auto& row : rig.rows)
        text += row.action + row.result + row.target_id + row.detail;
    CHECK_FALSE(text.empty());
    CHECK(text.find(kVendorText) == std::string::npos);
    CHECK(text.find("X-RateLimit") == std::string::npos);
    CHECK(text.find("x-ratelimit") == std::string::npos);
}

TEST_CASE("sender: a pack that declares nothing is never observed", "[outbound_sender][quota]") {
    Rig rig;
    rig.transport.result = definite(201);
    rig.transport.result.core.response_headers = {{"X-RateLimit-Remaining", "0"},
                                                  {"X-RateLimit-Reset", epoch_in(600s)}};
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 2);
    CHECK(rig.transport.sends == 2); // nothing was learned from the headers
    for (const char* result : {"budget", "none", "unreadable"})
        CHECK(rig.counter(kObservations, "result", result) == 0.0);
}

TEST_CASE("sender: each answer of a declared pack is counted as budget, none or unreadable",
          "[outbound_sender][quota]") {
    const auto counts = [](Rig& rig) {
        return std::vector<double>{rig.counter(kObservations, "result", "budget"),
                                   rig.counter(kObservations, "result", "none"),
                                   rig.counter(kObservations, "result", "unreadable")};
    };
    SECTION("a readable budget") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(201, "7", 600s);
        rig.tick();
        CHECK(counts(rig) == std::vector<double>{1.0, 0.0, 0.0});
    }
    SECTION("no declared header on the answer") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = definite(201);
        rig.tick();
        CHECK(counts(rig) == std::vector<double>{0.0, 1.0, 0.0});
    }
    SECTION("a declared header that cannot be read, whatever its letter case") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = definite(201);
        rig.transport.result.core.response_headers = {{"x-ratelimit-remaining", "not a number"}};
        rig.tick();
        CHECK(counts(rig) == std::vector<double>{0.0, 0.0, 1.0});
    }
    SECTION("a send that was not made reads no answer") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::DestinationRefused;
        rig.tick();
        CHECK(counts(rig) == std::vector<double>{0.0, 0.0, 0.0});
    }
}

TEST_CASE("sender: a quota unit reserved before the send is given back on every refusal that "
          "follows",
          "[outbound_sender][quota]") {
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
        {"the request cannot be rendered",
         [](Rig& r) { r.backend.queue[0].variables = std::string{}; },
         [](Rig&) {
         }},
        {"the credential does not fit its header", [](Rig& r) { r.backend.secret = "bad\tsecret"; },
         [](Rig& r) {
             r.backend.secret = kSecret;
         }},
        {"the claim has no room left for a send",
         [](Rig& r) {
             r.backend.on_claim = [&r] {
                 r.clock += 85s;
             };
         },
         [](Rig& r) {
             r.backend.on_claim = nullptr;
         }},
        {"the intent audit row cannot be stored",
         [](Rig& r) { r.fail_action = "outbound.request.send_intent"; },
         [](Rig& r) {
             r.fail_action.clear();
         }},
        {"the intent insert is refused", [](Rig& r) { r.backend.intent = false; },
         [](Rig& r) {
             r.backend.intent = true;
         }},
        {"the intent insert throws",
         [](Rig& r) {
             r.backend.on_intent = [] {
                 throw std::runtime_error("store blew up");
             };
         },
         [](Rig& r) {
             r.backend.on_intent = nullptr;
         }},
        {"leadership is lost after the intent",
         [](Rig& r) {
             r.backend.on_intent = [&r] {
                 r.leader = false;
             };
         },
         [](Rig& r) {
             r.backend.on_intent = nullptr;
             r.leader = true;
         }},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        row.arrange(rig);
        rig.tick();
        CHECK(rig.transport.sends == 0);
        // A reserved unit that was left behind would make the next claim wait to learn.
        row.disarm(rig);
        rig.backend.queue.clear();
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        rig.tick();
        CHECK(rig.transport.sends == 1);
        CHECK(rig.counter(kDeferred, "reason", "learning") == 0.0);
    }
}

TEST_CASE("sender: the quota series are seeded at zero", "[outbound_sender][metrics][quota]") {
    Rig rig;
    const std::string text = rig.metrics.serialize();
    for (const char* reason : {"group_held", "budget_exhausted", "learning"})
        CHECK(text.find(std::string{kDeferred} + "{reason=\"" + reason + "\"} 0") !=
              std::string::npos);
    for (const char* result : {"budget", "none", "unreadable"})
        CHECK(text.find(std::string{kObservations} + "{result=\"" + result + "\"} 0") !=
              std::string::npos);
    CHECK(text.find(std::string{kGroupHolds} + " 0") != std::string::npos);
    // No connection, group, pack or definition label on any of them.
    for (const char* name : {kDeferred, kObservations, kGroupHolds})
        for (const char* label : {"connection", "group", "pack", "definition"})
            CHECK(text.find(std::string{name} + "{" + label) == std::string::npos);
}

// --- the 30 s send deadline (sender level; the transport's own deadline has its own cases) -----

TEST_CASE("sender: an unclear send of a class C mutation opens its check and sends nothing "
          "after it",
          "[outbound_sender][outbound_probe]") {
    Rig rig;
    rig.backend.queue = {rig.pack_record("probe_api", "create_record")};
    SECTION("the response was lost") {
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::Ambiguous;
        rig.transport.result.core.reason = OutcomeReason::DeadlineExceeded;
    }
    SECTION("a 503") {
        rig.transport.result = definite(503, "{}");
    }
    SECTION("the transport throws") {
        rig.transport.throws = true;
    }
    CHECK(rig.tick() == 1);
    CHECK(rig.tick() == 0);
    // The one send is the mutation, with its key in the body: the check is a later claim.
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    const auto wire_key = derive_wire_key(kId, 1);
    REQUIRE(wire_key.has_value());
    CHECK(rig.transport.seen->method == "POST");
    CHECK(rig.transport.seen->body.find(*wire_key) != std::string::npos);
    // The intent carries the settle delay, so a claim lost after it still opens the check.
    REQUIRE(rig.backend.intent_delays.size() == 1);
    CHECK(rig.backend.intent_delays[0] == std::optional<std::chrono::seconds>{30s});
    REQUIRE(rig.backend.settles.size() == 1);
    const auto& settle = rig.backend.settles[0];
    CHECK(settle.to == S::NeedsResolution);
    CHECK(settle.probe == ProbeStep::Open);
    CHECK(settle.probe_delay == 30s);
    CHECK_FALSE(settle.duplicate_found);
    CHECK((settle.reason == "ambiguous_send" || settle.reason == "sender_exception"));
    CHECK(rig.backend.releases.empty());
}

TEST_CASE("sender: a success a condition cannot be read from is not recorded as delivered",
          "[outbound_sender]") {
    const char* id = "create_record";
    const char* body = "";
    auto probe = ProbeStep::None;
    SECTION("a list that is not a list") {
        body = R"({"items":"x"})";
    }
    SECTION("a body that is not JSON") {
        body = "<html>";
    }
    SECTION("a rule that calls it ambiguous") {
        body = R"({"items":[{"state":"failed"}]})";
    }
    SECTION("a class C mutation opens its check") {
        id = "create_checked";
        body = R"({"items":"x"})";
        probe = ProbeStep::Open;
    }
    Rig rig;
    rig.backend.queue = {rig.pack_record("conditions_api", id)};
    rig.transport.result = definite(200, body);
    CHECK(rig.tick() == 1);
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
    CHECK(rig.backend.settles[0].reason == "ambiguous_send");
    CHECK(rig.backend.settles[0].probe == probe);
    // The same definition, with an answer that can be read.
    Rig clean;
    clean.backend.queue = {clean.pack_record("conditions_api", id)};
    clean.transport.result = definite(200, R"({"items":[{"state":"ok"}]})");
    CHECK(clean.tick() == 1);
    REQUIRE(clean.backend.settles.size() == 1);
    CHECK(clean.backend.settles[0].to == S::Delivered);
    CHECK(clean.backend.settles[0].reason == "delivered");
}

TEST_CASE("sender: a started job waits for an operator and is never delivered or sent again",
          "[outbound_sender]") {
    const auto run = [](SendResult answer) {
        Rig rig;
        rig.backend.queue = {rig.pack_record("jobs_api", "start_job")};
        rig.transport.result = std::move(answer);
        CHECK(rig.tick() == 1);
        CHECK(rig.tick() == 0);
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.releases.empty());
        return rig.backend.settles[0];
    };
    SECTION("a 202 with a job reference") {
        const auto settle = run(definite(202, R"({"job":{"id":"job-17"}})"));
        CHECK(settle.to == S::NeedsResolution);
        CHECK(settle.reason == "ambiguous_send");
        CHECK(settle.probe == ProbeStep::None);
        CHECK_FALSE(settle.external_ref.has_value());
    }
    SECTION("its outcome row says the send was unclear and holds no reference") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("jobs_api", "start_job")};
        rig.transport.result = definite(202, R"({"job":{"id":"job-17"}})");
        CHECK(rig.tick() == 1);
        REQUIRE(rig.rows.size() == 2);
        CHECK(rig.rows[1].action == "outbound.request.outcome");
        CHECK(rig.rows[1].result == "recorded"); // not a clean success
        CHECK(rig.rows[1].detail.find("reason=ambiguous_send") != std::string::npos);
        CHECK(rig.rows[1].detail.find("has_ref=false") != std::string::npos);
        CHECK(rig.rows[1].detail.find("job-17") == std::string::npos);
    }
    SECTION("a 202 whose reference cannot be read") {
        for (const char* body :
             {R"({"job":{}})", R"({"job":{"id":"a/b"}})", R"({"job":{"id":true}})", "", "<html>"}) {
            INFO(body);
            const auto settle = run(definite(202, body));
            CHECK(settle.to == S::NeedsResolution);
            CHECK(settle.reason == "ambiguous_send");
        }
    }
    SECTION("a success no rule matched is not assumed") {
        const auto settle = run(definite(201, R"({"id":"abc"})"));
        CHECK(settle.to == S::NeedsResolution);
        CHECK(settle.reason == "ambiguous_send");
    }
    SECTION("a redirect rule that assumes the effect is not followed") {
        const auto settle = run(definite(302, ""));
        CHECK(settle.to == S::NeedsResolution);
        CHECK(settle.reason == "ambiguous_send");
    }
    SECTION("a 2xx answer that did not finish is not assumed") {
        SendResult cut;
        cut.core.outcome = SendOutcome::EffectAssumed;
        cut.core.reason = OutcomeReason::SuccessTruncated;
        cut.core.status = 202;
        const auto settle = run(std::move(cut));
        CHECK(settle.to == S::NeedsResolution);
        CHECK(settle.reason == "ambiguous_send");
    }
    SECTION("a job that finished at once is delivered") {
        const auto settle = run(definite(200, R"({"id":"abc"})"));
        CHECK(settle.to == S::Delivered);
        CHECK(settle.reason == "delivered");
        CHECK(settle.external_ref == std::optional<std::string>{"abc"});
    }
}

TEST_CASE("sender: a mutation of any other class opens no check",
          "[outbound_sender][outbound_probe]") {
    Rig rig; // the default request is a class D mutation, answered with a 503
    rig.transport.result = definite(503, "{}");
    CHECK(rig.tick() == 1);
    REQUIRE(rig.backend.intent_delays.size() == 1);
    CHECK_FALSE(rig.backend.intent_delays[0].has_value());
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
    CHECK(rig.backend.settles[0].probe == ProbeStep::None);
    CHECK(rig.backend.settles[0].probe_delay == 0s);
    // A delivered class C mutation opens none either.
    Rig delivered;
    delivered.backend.queue = {delivered.pack_record("probe_api", "create_record")};
    delivered.transport.result = definite(201);
    CHECK(delivered.tick() == 1);
    REQUIRE(delivered.backend.settles.size() == 1);
    CHECK(delivered.backend.settles[0].to == S::Delivered);
    CHECK(delivered.backend.settles[0].probe == ProbeStep::None);
}

TEST_CASE("sender: a send that outlives the 30 s deadline is ambiguous and is never repeated",
          "[outbound_sender][outbound_deadline]") {
    Rig rig;
    const auto start = rig.clock;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        rig.clock += kSendDeadline + 400ms;
        return deadline_exceeded();
    };
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.deadline.has_value());
    CHECK(rig.transport.deadline->at == start + kSendDeadline);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
    CHECK(rig.backend.settles[0].reason == "ambiguous_send");
    CHECK(rig.transport.sends == 1);
    CHECK(std::ranges::count(rig.log, "intent") == 1);
    CHECK(rig.index("intent") < rig.index("send"));
    CHECK(rig.backend.releases.empty());
    for (const char* why : {"not_sent", "no_effect", "read_failed", "auth_failed", "throttled"})
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", why) == 0.0);
    CHECK(rig.counter("yuzu_server_outbound_throttled_total") == 0.0);
    CHECK(rig.counter("yuzu_server_outbound_send_status_class_total", "class", "none") == 1.0);
}

TEST_CASE("sender: the spacing after a 30 s send runs from the end of the send, not its start",
          "[outbound_sender][outbound_deadline][outbound_pacer]") {
    Rig rig{250ms};
    int calls = 0;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        if (++calls == 1) {
            rig.clock += kSendDeadline + 400ms;
            return deadline_exceeded();
        }
        return definite(201);
    };
    CHECK(rig.tick() == 1);
    // 100 ms after the send ended: still inside the 250 ms interval, though the send began 30 s
    // ago.
    rig.clock += 100ms;
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK(rig.backend.releases[0].delay == 1s);
    // 300 ms after it ended: free.
    rig.clock += 200ms;
    rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2);
}

TEST_CASE("sender: a send that hangs holds neither its connection nor its group",
          "[outbound_sender][outbound_deadline]") {
    // No hold follows a send that never answered. A hanging vendor is
    // met again at once on the same connection and in the same group.
    const auto hanging = map_result(input(C::Ambiguous, T::Ambiguous), kCeiling);
    CHECK(hanging.pacer_hold == 0s);
    CHECK(hanging.group_hold == 0s);
    CHECK_FALSE(hanging.throttled);

    Rig rig;
    rig.backend.conn->spec.quota_group = "g";
    rig.add_connection(8, "g");
    rig.backend.queue = {rig.record()};
    int calls = 0;
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        if (++calls == 1) {
            rig.clock += kSendDeadline + 400ms;
            return deadline_exceeded();
        }
        return definite(201);
    };
    CHECK(rig.tick() == 1);
    rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", 7));
    rig.backend.queue.push_back(rig.pack_record("example_api", "create_record", 8));
    CHECK(rig.tick() == 2);
    CHECK(rig.transport.sends == 3);
    CHECK(rig.backend.releases.empty());
    CHECK(rig.counter(kGroupHolds) == 0.0);
    for (const char* reason : {"group_held", "budget_exhausted", "learning"})
        CHECK(rig.counter(kDeferred, "reason", reason) == 0.0);
}

TEST_CASE("sender: a send cut before a byte was written is not sent, and gives its unit back",
          "[outbound_sender][outbound_deadline][quota]") {
    SECTION("the request waits and is retried") {
        Rig rig;
        rig.transport.script = [&](const PreparedRequest&) -> SendResult {
            rig.clock += kSendDeadline + 400ms;
            return deadline_during_connect();
        };
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::RetryWait);
        CHECK(rig.backend.settles[0].reason == "not_sent");
        CHECK(rig.backend.settles[0].delay == kBackoffBase);
        // The intent was written before the send; the settle, not a reclaim, ends the attempt.
        CHECK(std::ranges::count(rig.log, "intent") == 1);
        CHECK(rig.backend.releases.empty());
        CHECK(rig.counter("yuzu_server_outbound_retries_total", "reason", "not_sent") == 1.0);
    }
    SECTION("the unit of a declared pack is not spent") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.transport.result = budget_answer(201, "1", 600s); // one unit left
        CHECK(rig.tick() == 1);
        rig.transport.script = [&](const PreparedRequest&) -> SendResult {
            rig.clock += kSendDeadline + 400ms;
            return deadline_during_connect();
        };
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        rig.transport.script = nullptr;
        rig.transport.result = definite(201);
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 3);
        CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 0.0);
    }
}

TEST_CASE("sender: a send that may have reached the vendor spends the unit of a declared pack",
          "[outbound_sender][outbound_deadline][quota]") {
    Rig rig;
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    rig.transport.result = budget_answer(201, "1", 600s); // one unit left
    CHECK(rig.tick() == 1);
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        rig.clock += kSendDeadline + 400ms;
        return deadline_exceeded();
    };
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    CHECK(rig.tick() == 1);
    rig.transport.script = nullptr;
    rig.transport.result = definite(201);
    rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 2); // the third claim waits for the window
    CHECK(rig.counter(kDeferred, "reason", "budget_exhausted") == 1.0);
}

TEST_CASE("sender: the claim keeps room for a 30 s send, and a claim that has none is held first",
          "[outbound_sender][outbound_deadline][quota]") {
    SECTION("30.4 s spent after the intent still leaves room: the send goes") {
        Rig rig;
        rig.backend.on_intent = [&] {
            rig.clock += 30s + 400ms;
        };
        rig.tick();
        CHECK(rig.transport.sends == 1);
        CHECK(rig.backend.releases.empty());
    }
    SECTION("a claim 84.6 s old is held before the intent, and its quota unit is given back") {
        Rig rig;
        rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
        rig.backend.on_claim = [&] {
            rig.clock += 84s + 600ms;
        };
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].reason == "claim_too_short");
        CHECK(rig.counter(kRefused, "reason", "claim_too_short") == 1.0);
        // The unit reserved for it was not left behind.
        rig.backend.on_claim = nullptr;
        rig.backend.queue.push_back(rig.pack_record("budget_api", "create_record"));
        rig.tick();
        CHECK(rig.transport.sends == 1);
        CHECK(rig.counter(kDeferred, "reason", "learning") == 0.0);
    }
}

TEST_CASE("sender: with no injected random source the delay is jittered within its bounds",
          "[outbound_sender]") {
    // The production source: every delay is a whole number of seconds from 1 to the ceiling, and
    // over many draws it is not always the ceiling.
    std::set<std::int64_t> seen;
    for (int i = 0; i < 60; ++i) {
        Rig rig{0ms, 1, true};
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::DestinationRefused;
        rig.tick();
        const auto delay = rig.backend.settles.at(0).delay;
        CHECK(delay >= 1s);
        CHECK(delay <= kBackoffBase);
        seen.insert(delay.count());
    }
    CHECK(seen.size() >= 2);
}

TEST_CASE("sender: the in-flight gauge returns to zero after an attempt", "[outbound_sender]") {
    Rig rig;
    rig.tick();
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_in_flight 0") != std::string::npos);
}

TEST_CASE("sender: run() returns once the stop flag is set, with the work done",
          "[outbound_sender]") {
    Rig rig;
    rig.on_audit = [&](const SubmitAuditRow& row) {
        if (row.action == "outbound.request.outcome")
            rig.stop = true;
    };
    rig.sender->run(); // one worker: this thread
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].to == S::Delivered);
}

TEST_CASE("sender: run() with no stop function ends at once", "[outbound_sender]") {
    // An empty stop function can never be satisfied: it is read as "stop", not as "run forever".
    Rig rig;
    rig.backend.queue.clear();
    // (the Rig always wires a stop function, so build the dependency set by hand)
    SenderDeps deps{rig.backend,
                    rig.catalogue,
                    rig.transport,
                    rig.authority,
                    {},
                    {},
                    {},
                    {},
                    {},
                    {},
                    nullptr,
                    {},
                    0ms,
                    2};
    OutboundSender sender{std::move(deps)};
    sender.run();
    SUCCEED();
}

TEST_CASE("sender: the metrics added in part 2 are seeded at zero", "[outbound_sender][metrics]") {
    Rig rig;
    const std::string text = rig.metrics.serialize();
    for (const char* why : {"not_sent", "no_effect", "read_failed", "auth_failed", "throttled"})
        CHECK(text.find(std::string{"yuzu_server_outbound_retries_total{reason=\""} + why +
                        "\"} 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_throttled_total 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_throttle_beyond_horizon_total 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_in_flight 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_paced_total 0") != std::string::npos);
}

TEST_CASE("sender: a stale settle writes only late evidence and counts", "[outbound_sender]") {
    Rig rig;
    rig.backend.settle_result = false;
    rig.tick();
    REQUIRE(rig.backend.late.size() == 1);
    CHECK(rig.backend.late[0].first == kToken);
    CHECK(rig.backend.late[0].second == "delivered");
    CHECK(rig.counter("yuzu_server_outbound_stale_settlements_total") == 1.0);
    CHECK_FALSE(rig.logged("audit:outbound.request.outcome")); // the new leader owns the outcome
    CHECK(rig.backend.marked.empty());
}

TEST_CASE("sender: leadership lost between the intent and the settle still records the late "
          "result and counts it",
          "[outbound_sender]") {
    Rig rig;
    // The fence goes away once the intent is written (the elector knows it lost leadership).
    rig.backend.on_intent = [&rig] {
        rig.fence = std::nullopt;
    };
    rig.tick();
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.settles.empty()); // no settle ran: the request state is not touched
    REQUIRE(rig.backend.late.size() == 1);
    CHECK(rig.backend.late[0].first == kToken);
    CHECK(rig.backend.late[0].second == "delivered");
    CHECK(rig.counter("yuzu_server_outbound_stale_settlements_total") == 1.0);
    CHECK(rig.backend.releases.empty());
    CHECK(rig.backend.marked.empty());
    CHECK_FALSE(rig.logged("audit:outbound.request.outcome"));
}

TEST_CASE("sender: an exception after the send with no fence still records the late result",
          "[outbound_sender]") {
    Rig rig;
    rig.backend.on_intent = [&rig] {
        rig.fence = std::nullopt;
    };
    rig.transport.throws = true;
    rig.tick();
    CHECK(rig.backend.settles.empty());
    REQUIRE(rig.backend.late.size() == 1);
    CHECK(rig.backend.late[0].second == "exception");
    CHECK(rig.counter("yuzu_server_outbound_stale_settlements_total") == 1.0);
}

TEST_CASE("sender: a settle that errors records the late result and does not count a stale "
          "settlement",
          "[outbound_sender]") {
    Rig rig;
    rig.backend.settle_result = std::unexpected(Err::DbError);
    rig.tick();
    CHECK(rig.backend.settles.size() == 1);
    REQUIRE(rig.backend.late.size() == 1);
    CHECK(rig.backend.late[0].second == "delivered");
    CHECK(rig.counter("yuzu_server_outbound_stale_settlements_total") == 0.0);
    CHECK_FALSE(rig.logged("audit:outbound.request.outcome"));
}

TEST_CASE("sender: a failed outcome audit never re-sends and leaves audit_owed set",
          "[outbound_sender]") {
    Rig rig;
    rig.fail_action = "outbound.request.outcome";
    rig.tick();
    CHECK(rig.transport.sends == 1);
    CHECK(rig.backend.settles.size() == 1);
    CHECK(rig.backend.marked.empty());
    CHECK(rig.backend.releases.empty());
}

TEST_CASE("sender: the injected header is wiped on success, exception and stale paths",
          "[outbound_sender]") {
    const auto all_zero = [](const std::string& v) {
        return !v.empty() && std::ranges::all_of(v, [](char c) { return c == '\0'; });
    };
    SECTION("success") {
        Rig rig;
        rig.tick();
        REQUIRE(rig.wiped_values.size() == 1);
        CHECK(all_zero(rig.wiped_values[0]));
    }
    SECTION("exception during the send") {
        Rig rig;
        rig.transport.throws = true;
        rig.tick();
        REQUIRE(rig.wiped_values.size() == 1);
        CHECK(all_zero(rig.wiped_values[0]));
    }
    SECTION("stale settle") {
        Rig rig;
        rig.backend.settle_result = false;
        rig.tick();
        REQUIRE(rig.wiped_values.size() == 1);
        CHECK(all_zero(rig.wiped_values[0]));
    }
    SECTION("a send refused after the credential was injected is wiped too") {
        Rig rig;
        rig.backend.intent = false;
        rig.tick();
        REQUIRE(rig.wiped_values.size() == 1);
        CHECK(all_zero(rig.wiped_values[0]));
    }
}

TEST_CASE("sender[security]: no secret, user, title, wire key or vendor text reaches an audit row",
          "[outbound_sender][security]") {
    Rig rig;
    rig.transport.result =
        definite(201, std::string{R"({"id":"abc","msg":")"} + kVendorText + "\"}");
    rig.tick();
    Rig refused; // a denial path too
    refused.authority.verdict = AuthorityVerdict::Denied;
    refused.tick();
    const auto wire_key = derive_wire_key(kId, 1);
    REQUIRE(wire_key.has_value());
    for (const auto* r : {&rig, &refused}) {
        REQUIRE_FALSE(r->rows.empty());
        for (const auto& row : r->rows) {
            const std::string all = row.principal + "|" + row.correlation_id + "|" + row.action +
                                    "|" + row.result + "|" + row.target_id + "|" + row.detail;
            INFO(all);
            CHECK(all.find(kSecret) == std::string::npos);
            CHECK(all.find(kTitle) == std::string::npos);
            CHECK(all.find(kVendorText) == std::string::npos);
            CHECK(all.find(*wire_key) == std::string::npos);
            CHECK(all.find("alice") == std::string::npos); // the submitter is not repeated either
            CHECK(row.principal == "system:outbound-sender");
        }
    }
}

TEST_CASE("sender: ticks stop at the claim cap, and a stop request ends a tick",
          "[outbound_sender]") {
    Rig rig;
    rig.backend.queue.clear();
    for (std::size_t i = 0; i < kMaxClaimsPerTick + 5; ++i)
        rig.backend.queue.push_back(rig.record());
    CHECK(rig.tick() == kMaxClaimsPerTick);
    CHECK(rig.backend.queue.size() == 5);
    rig.stop = true;
    CHECK(rig.tick() == 0);
}

TEST_CASE("sender: reclaimed and expired work is counted by kind", "[outbound_sender]") {
    Rig rig;
    rig.backend.queue.clear();
    rig.backend.reclaim = ReclaimCounts{2, 3, 4};
    rig.tick();
    CHECK(rig.counter("yuzu_server_outbound_reclaimed_total", "kind", "unsent") == 2.0);
    CHECK(rig.counter("yuzu_server_outbound_reclaimed_total", "kind", "ambiguous") == 3.0);
    CHECK(rig.counter("yuzu_server_outbound_reclaimed_total", "kind", "check") == 4.0);
}

TEST_CASE("sender: a non-2xx definite answer counts its status class", "[outbound_sender]") {
    Rig rig;
    rig.transport.result = definite(503, "{}");
    rig.tick();
    CHECK(rig.counter("yuzu_server_outbound_send_status_class_total", "class", "5xx") == 1.0);
    CHECK(rig.counter("yuzu_server_outbound_send_status_class_total", "class", "2xx") == 0.0);
    CHECK(status_class(204) == "2xx");
    CHECK(status_class(302) == "3xx");
    CHECK(status_class(404) == "4xx");
    CHECK(status_class(0) == "none");
}

TEST_CASE("sender: refusal names are unique and the hold/denial split is the ruled one",
          "[outbound_sender]") {
    std::vector<std::string_view> names;
    for (std::size_t i = 0; i < kSendRefusalCount; ++i)
        names.push_back(send_refusal_name(static_cast<SendRefusal>(i)));
    std::ranges::sort(names);
    CHECK(std::ranges::adjacent_find(names) == names.end());
    CHECK(send_refusal_name(SendRefusal::kCount) == "unknown");
    CHECK(send_refusal_is_hold(SendRefusal::ConnectionPaused));
    CHECK(send_refusal_is_hold(SendRefusal::CredentialUnavailable));
    CHECK(send_refusal_is_hold(SendRefusal::ClaimTooShort));
    CHECK(send_refusal_name(SendRefusal::ClaimTooShort) == "claim_too_short");
    CHECK_FALSE(send_refusal_is_hold(SendRefusal::CredentialMismatch));
    CHECK_FALSE(send_refusal_is_hold(SendRefusal::CredentialMissing));
    CHECK_FALSE(send_refusal_is_hold(SendRefusal::PackChanged));
    CHECK_FALSE(send_refusal_is_hold(SendRefusal::RenderFault));
}

TEST_CASE("audit throttle: one row per key per window, a bounded key set", "[outbound_sender]") {
    AuditThrottle throttle{5min};
    const auto t0 = AuditThrottle::Clock::now();
    CHECK(throttle.admit("a", t0));
    CHECK_FALSE(throttle.admit("a", t0 + 4min));
    CHECK(throttle.admit("b", t0 + 4min));
    CHECK(throttle.admit("a", t0 + 5min));
    for (std::size_t i = 0; i < AuditThrottle::kMaxKeys + 10; ++i)
        (void)throttle.admit("k" + std::to_string(i), t0 + 5min);
    CHECK_FALSE(
        throttle.admit("brand-new", t0 + 5min));    // full of live keys: refused, not unbounded
    CHECK(throttle.admit("brand-new", t0 + 11min)); // they aged out
}

TEST_CASE("sender: the function authority answers by its function, and Unknown without one",
          "[outbound_sender]") {
    const FunctionSubmitterAuthority empty{{}};
    CHECK(empty.check("alice") == AuthorityVerdict::Unknown);
    const FunctionSubmitterAuthority by_name{[](std::string_view who) {
        return who == "alice" ? AuthorityVerdict::Permitted : AuthorityVerdict::Denied;
    }};
    CHECK(by_name.check("alice") == AuthorityVerdict::Permitted);
    CHECK(by_name.check("bob") == AuthorityVerdict::Denied);
}

TEST_CASE("sender[security]: no secret, title, wire key or vendor text reaches a log line or a "
          "metric",
          "[outbound_sender][security]") {
    std::ostringstream log;
    auto logger = std::make_shared<spdlog::logger>(
        "outbound_sender_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
    logger->set_level(spdlog::level::trace);
    const auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    Rig rig;
    rig.backend.queue.push_back(rig.record());
    rig.backend.queue.push_back(rig.record());
    rig.backend.queue.push_back(rig.record());
    rig.transport.result =
        definite(503, std::string{R"({"id":"abc","msg":")"} + kVendorText + "\"}");
    rig.tick();                        // a non-2xx answer: an info line with the class
    rig.backend.settle_result = false; // a stale settle
    rig.backend.queue.push_back(rig.record());
    rig.tick();
    rig.transport.throws = true; // the transport throws after the intent
    auto other_connection = rig.record();
    other_connection.connection_id = 8; // connection 7's circuit is open by now: use another
    rig.backend.queue.push_back(other_connection);
    rig.tick();
    CHECK(rig.transport.sends == 6);
    spdlog::set_default_logger(previous);
    logger->flush();
    const auto wire_key = derive_wire_key(kId, 1);
    REQUIRE(wire_key.has_value());
    const std::string text = log.str() + rig.metrics.serialize();
    CHECK_FALSE(text.empty());
    CHECK(text.find(kSecret) == std::string::npos);
    CHECK(text.find(kTitle) == std::string::npos);
    CHECK(text.find(kVendorText) == std::string::npos);
    CHECK(text.find(*wire_key) == std::string::npos);
    CHECK(text.find("alice") == std::string::npos);
    CHECK(text.find("status class 5xx") != std::string::npos);
}

TEST_CASE("sender: an exception before the intent holds the request and sends nothing",
          "[outbound_sender]") {
    Rig rig;
    rig.authority.throws = true;
    CHECK_NOTHROW(rig.tick());
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("intent"));
    CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
    CHECK(rig.backend.settles.empty());
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "internal_error");
    CHECK(rig.counter(kRefused, "reason", "internal_error") == 1.0);
}

TEST_CASE("sender: a credential the header cannot carry ends the request dead before the intent",
          "[outbound_sender]") {
    Rig rig;
    rig.backend.secret = "bad\tsecret"; // a control byte is not a visible ASCII credential
    rig.tick();
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("intent"));
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::Dead);
    CHECK(rig.backend.releases[0].reason == "inject_failed");
    CHECK(rig.counter(kRefused, "reason", "inject_failed") == 1.0);
}

TEST_CASE("sender: housekeeping and claim errors are survived and never send",
          "[outbound_sender]") {
    SECTION("expire_due fails: the tick still reclaims and claims") {
        Rig rig;
        rig.backend.expire_error = Err::DbError;
        CHECK(rig.tick() == 1);
        CHECK(rig.logged("reclaim"));
        CHECK(rig.transport.sends == 1);
    }
    SECTION("reclaim_expired fails: the tick still claims, and counts no reclaim") {
        Rig rig;
        rig.backend.reclaim = std::unexpected(Err::DbError);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 1);
        CHECK(rig.counter("yuzu_server_outbound_reclaimed_total", "kind", "unsent") == 0.0);
    }
    SECTION("claim_next fails: nothing is attempted and nothing is sent") {
        Rig rig;
        rig.backend.claim_error = Err::DbError;
        CHECK(rig.tick() == 0);
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.releases.empty());
        CHECK(rig.backend.settles.empty());
    }
}

TEST_CASE("sender: requests that expired undelivered are logged as a count and nothing else",
          "[outbound_sender]") {
    const auto run = [](const std::function<void(Rig&)>& arrange) {
        std::ostringstream log;
        auto logger = std::make_shared<spdlog::logger>(
            "outbound_sender_expired_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
        logger->set_level(spdlog::level::trace);
        const auto previous = spdlog::default_logger();
        spdlog::set_default_logger(logger);
        {
            Rig rig;
            arrange(rig);
            rig.tick();
        }
        spdlog::set_default_logger(previous);
        logger->flush();
        return log.str();
    };
    const std::string first = "11111111-1111-4111-8111-111111111111";
    SECTION("three expired: one warning that says 3, and no id") {
        const std::string text = run([&](Rig& rig) {
            rig.backend.expired_ids = {first, "22222222-2222-4222-8222-222222222222",
                                       "33333333-3333-4333-8333-333333333333"};
        });
        CHECK(text.find("3 request(s) expired before they were delivered") != std::string::npos);
        CHECK(text.find("[warning]") != std::string::npos);
        CHECK(text.find(first) == std::string::npos);
        CHECK(text.find("alice") == std::string::npos);
    }
    SECTION("none expired: nothing is logged about it") {
        const std::string text = run([](Rig&) {});
        CHECK(text.find("expired before they were delivered") == std::string::npos);
    }
    SECTION("the read fails: today's warning, and no count") {
        const std::string text = run([](Rig& rig) { rig.backend.expire_error = Err::DbError; });
        CHECK(text.find("expiring requests failed") != std::string::npos);
        CHECK(text.find("expired before they were delivered") == std::string::npos);
    }
}

TEST_CASE("sender: a release that fails or is stale writes no audit row and sends nothing",
          "[outbound_sender]") {
    SECTION("a hold whose release errors") {
        Rig rig;
        rig.backend.conn->paused = true;
        rig.backend.release_result = std::unexpected(Err::DbError);
        CHECK_NOTHROW(rig.tick());
        CHECK(rig.transport.sends == 0);
        CHECK(rig.rows.empty());
        CHECK(rig.counter(kRefused, "reason", "connection_paused") == 1.0); // the counter is first
    }
    SECTION("a denial whose release is stale (false): no audit row, nothing marked") {
        Rig rig;
        rig.authority.verdict = AuthorityVerdict::Denied;
        rig.backend.release_result = false;
        rig.tick();
        CHECK(rig.rows.empty());
        CHECK(rig.backend.marked.empty());
    }
    SECTION("a denial whose audit row cannot be stored leaves audit_owed set") {
        Rig rig;
        rig.authority.verdict = AuthorityVerdict::Denied;
        rig.fail_action = "outbound.request.authorization_revoked";
        rig.tick();
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].audit_owed);
        CHECK(rig.backend.marked.empty());
    }
}

TEST_CASE("sender: leadership lost after the claim writes nothing", "[outbound_sender]") {
    SECTION("before the intent: no intent, no send, no release") {
        Rig rig;
        rig.backend.on_claim = [&rig] {
            rig.fence = std::nullopt;
        };
        rig.tick();
        CHECK(rig.transport.sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        CHECK(rig.backend.releases.empty());
        CHECK(rig.backend.settles.empty());
    }
    SECTION("before a release: the hold is counted but the claim is left to expire") {
        Rig rig;
        rig.backend.conn->paused = true;
        rig.backend.on_claim = [&rig] {
            rig.fence = std::nullopt;
        };
        rig.tick();
        CHECK(rig.backend.releases.empty());
        CHECK(rig.rows.empty());
        CHECK(rig.counter(kRefused, "reason", "connection_paused") == 1.0);
    }
}

TEST_CASE("sender: a late result or an audit mark that fails does not throw or change the count",
          "[outbound_sender]") {
    SECTION("the late result is not stored after a stale settle: still counted") {
        Rig rig;
        rig.backend.settle_result = false;
        rig.backend.late_result = std::unexpected(Err::DbError);
        CHECK_NOTHROW(rig.tick());
        CHECK(rig.backend.late.size() == 1);
        CHECK(rig.counter("yuzu_server_outbound_stale_settlements_total") == 1.0);
    }
    SECTION("mark_audit_written fails after the outcome row: the settle stands, nothing re-sent") {
        Rig rig;
        rig.backend.mark_result = std::unexpected(Err::DbError);
        CHECK_NOTHROW(rig.tick());
        CHECK(rig.transport.sends == 1);
        CHECK(rig.backend.settles.size() == 1);
        CHECK(rig.backend.marked.size() == 1);
        CHECK(rig.backend.releases.empty());
    }
}

TEST_CASE("sender: the metrics are seeded at zero before any tick, and the audit_owed gauge "
          "follows the store",
          "[outbound_sender][metrics]") {
    Rig rig;
    // Read from the serialised registry, never through counter()/gauge(): a lookup creates a
    // missing series at 0, so it would pass with the seed loop deleted.
    const std::string text = rig.metrics.serialize();
    for (std::size_t i = 0; i < kSendRefusalCount; ++i)
        CHECK(text.find(std::string{kRefused} + "{reason=\"" +
                        std::string{send_refusal_name(static_cast<SendRefusal>(i))} + "\"} 0") !=
              std::string::npos);
    CHECK(text.find("yuzu_server_outbound_stale_settlements_total 0") != std::string::npos);
    for (const char* kind : {"unsent", "ambiguous", "check"})
        CHECK(text.find(std::string{"yuzu_server_outbound_reclaimed_total{kind=\""} + kind +
                        "\"} 0") != std::string::npos);
    for (const char* label : {"2xx", "3xx", "4xx", "5xx", "none"})
        CHECK(text.find(std::string{"yuzu_server_outbound_send_status_class_total{class=\""} +
                        label + "\"} 0") != std::string::npos);
    CHECK(text.find("yuzu_server_outbound_audit_owed 0") != std::string::npos);

    rig.backend.queue.clear();
    rig.backend.owed = 4;
    rig.tick();
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_audit_owed 4") != std::string::npos);
    rig.backend.owed = 1;
    rig.tick();
    CHECK(rig.metrics.serialize().find("yuzu_server_outbound_audit_owed 1") != std::string::npos);
}

TEST_CASE("sender: the oldest-owed gauge is seeded at zero, is set from the backend's read, and "
          "keeps its last value when the read fails",
          "[outbound_sender][metrics]") {
    Rig rig;
    const std::string name = "yuzu_server_outbound_audit_owed_oldest_seconds";
    // Read from the serialised registry, never through gauge(): a lookup creates a missing series
    // at 0, so it would pass with the seed deleted.
    CHECK(rig.metrics.serialize().find(name + " 0") != std::string::npos);
    CHECK(rig.metrics.serialize().find("# TYPE " + name + " gauge") != std::string::npos);

    rig.backend.queue.clear();
    rig.backend.oldest_age = 95;
    rig.tick();
    CHECK(rig.backend.oldest_reads == 1);
    CHECK(rig.metrics.serialize().find(name + " 95") != std::string::npos);
    // The read fails: the gauge keeps 95 (it is not zeroed, and the new age is not taken).
    rig.backend.oldest_age = 7;
    rig.backend.oldest_error = Err::Unavailable;
    rig.tick();
    CHECK(rig.backend.oldest_reads == 2);
    CHECK(rig.metrics.serialize().find(name + " 95") != std::string::npos);
    // The read answers again, and 0 is a value like any other.
    rig.backend.oldest_error.reset();
    rig.tick();
    CHECK(rig.metrics.serialize().find(name + " 7") != std::string::npos);
    rig.backend.oldest_age = 0;
    rig.tick();
    CHECK(rig.metrics.serialize().find(name + " 0") != std::string::npos);
    CHECK(rig.metrics.serialize().find(name + " 7") == std::string::npos);
}

TEST_CASE("sender: the retry delay follows the claim's attempt number, grows and stops at the cap",
          "[outbound_sender]") {
    // One fresh Rig per attempt number, so each row has its own sender and no other attempt's
    // history can shape the answer. The Rig's jitter answers the ceiling, so the delay is exact.
    // The map_result cases above pass explicit numbers; this one proves the sender hands the
    // claimed record's own attempt number to the backoff.
    const int attempts[] = {1, 2, 3, 5, 8, 9, 10, 12, 2'000'000'000};
    std::chrono::seconds previous{0};
    for (const int k : attempts) {
        INFO("claimed attempt_no " << k);
        Rig rig;
        rig.backend.queue.front().attempt_no = k;
        rig.transport.result = {};
        rig.transport.result.core.outcome = SendOutcome::NotSent;
        rig.transport.result.core.reason = OutcomeReason::PreWriteError;
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.settles.size() == 1);
        const auto& spec = rig.backend.settles.front();
        CHECK(spec.to == S::RetryWait);
        CHECK(spec.delay == backoff_ceiling(k));
        CHECK(spec.delay <= kBackoffCap);
        CHECK(spec.delay >= previous); // never shrinks as the attempt number rises
        if (k >= 9)
            CHECK(spec.delay == kBackoffCap);
        previous = spec.delay;
    }
}

// ---- the circuit breaker in the sender ------------------------------------------------------

namespace {

/// The Rig's fake store behind a claim that records the connections it was asked to leave out. The
/// claim leaves them out as the real store does, unless `honour` is false: that is a claim that
/// reaches the sender although the circuit opened after the list was read.
class ExclusionBackend final : public SenderBackend {
public:
    explicit ExclusionBackend(FakeBackend& inner) : inner_(inner) {}
    bool honour = true;
    std::vector<std::vector<std::int64_t>> excluded_seen;

    bool open() const override { return inner_.open(); }
    RequestResult<std::vector<std::string>> expire_due(std::size_t limit) override {
        return inner_.expire_due(limit);
    }
    RequestResult<ReclaimCounts> reclaim_expired(std::size_t limit, const LeaderFence& f) override {
        return inner_.reclaim_expired(limit, f);
    }
    RequestResult<std::optional<RequestRecord>>
    claim_next(const LeaderFence& f, std::chrono::seconds,
               std::span<const std::int64_t> excluded) override {
        excluded_seen.emplace_back(excluded.begin(), excluded.end());
        inner_.note("claim");
        inner_.last_fence = f;
        if (inner_.claim_error)
            return std::unexpected(*inner_.claim_error);
        const auto it = std::ranges::find_if(inner_.queue, [&](const RequestRecord& r) {
            return !honour || std::ranges::find(excluded, r.connection_id) == excluded.end();
        });
        if (it == inner_.queue.end())
            return std::optional<RequestRecord>{};
        auto record = *it;
        inner_.queue.erase(it);
        if (inner_.on_claim)
            inner_.on_claim();
        return std::optional<RequestRecord>{std::move(record)};
    }
    RequestResult<bool>
    record_send_intent(std::string_view id, std::string_view token, const LeaderFence& f,
                       std::optional<std::chrono::seconds> probe_delay) override {
        return inner_.record_send_intent(id, token, f, probe_delay);
    }
    RequestResult<std::size_t> end_overdue_probes(std::size_t limit,
                                                  const LeaderFence& f) override {
        return inner_.end_overdue_probes(limit, f);
    }
    RequestResult<std::optional<DuplicateLook>>
    next_duplicate_look(const LeaderFence& f, std::span<const std::int64_t> excluded) override {
        return inner_.next_duplicate_look(f, excluded);
    }
    RequestResult<bool> record_duplicate_step(const LeaderFence& f, std::string_view id,
                                              const DuplicateStep& step) override {
        return inner_.record_duplicate_step(f, id, step);
    }
    RequestResult<bool> settle(std::string_view id, std::string_view token, const SettleSpec& spec,
                               const LeaderFence& f) override {
        return inner_.settle(id, token, spec, f);
    }
    RequestResult<bool> release_unsent(std::string_view id, std::string_view token,
                                       const ReleaseSpec& spec, const LeaderFence& f) override {
        return inner_.release_unsent(id, token, spec, f);
    }
    RequestResult<bool> record_late_result(std::string_view id, std::string_view token,
                                           std::string_view result) override {
        return inner_.record_late_result(id, token, result);
    }
    RequestResult<bool> mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                           std::string_view outcome_reason) override {
        return inner_.mark_audit_written(id, attempt_no, outcome_reason);
    }
    RequestResult<std::int64_t> count_audit_owed() const override {
        return inner_.count_audit_owed();
    }
    RequestResult<std::int64_t> oldest_audit_owed_age_seconds() const override {
        return inner_.oldest_audit_owed_age_seconds();
    }
    std::expected<Connection, ConnectionError> connection(std::int64_t id) const override {
        return inner_.connection(id);
    }
    std::expected<OpenedCredential, ConnectionError>
    open_credential(const Connection& snapshot) const override {
        return inner_.open_credential(snapshot);
    }

private:
    FakeBackend& inner_;
};

/// A Rig whose sender holds a breaker the test can read, and whose claim records the list it
/// was given. The clock is the Rig's `clock`; a test moves it by hand.
struct BreakerRig : Rig {
    ExclusionBackend wrapped;
    std::shared_ptr<OutboundCircuitBreaker> circuit;
    std::function<bool()> stop_fn; ///< empty: the Rig's stop flag

    explicit BreakerRig(CircuitBreakerConfig config = {})
        : Rig{}, wrapped(backend), circuit(std::make_shared<OutboundCircuitBreaker>(config)) {
        SenderDeps deps{wrapped,
                        catalogue,
                        transport,
                        authority,
                        [this](const SubmitAuditRow& row) {
                            log.push_back("audit:" + row.action);
                            rows.push_back(row);
                            return audit_ok;
                        },
                        [this] { return fence; },
                        [this] { return leader; },
                        [this] { return stop_fn ? stop_fn() : stop.load(); },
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
        backend.queue.clear();
    }
    ~BreakerRig() { sender.reset(); }
    BreakerRig(const BreakerRig&) = delete;
    BreakerRig& operator=(const BreakerRig&) = delete;
};

/// Replaces the queue with `n` claimed-looking requests of connection 7.
void queue_requests(Rig& rig, std::size_t n) {
    rig.backend.queue.clear();
    for (std::size_t i = 0; i < n; ++i)
        rig.backend.queue.push_back(rig.record());
}

/// Sends `n` requests that the vendor answers with a 503 (a Failure for the breaker), one tick.
void send_failures(BreakerRig& rig, std::size_t n) {
    rig.transport.result = definite(503, "{}");
    queue_requests(rig, n);
    rig.tick();
}

std::size_t rows_with(const Rig& rig, std::string_view action) {
    return static_cast<std::size_t>(std::ranges::count_if(
        rig.rows, [&](const SubmitAuditRow& row) { return row.action == action; }));
}

const SubmitAuditRow* first_row(const Rig& rig, std::string_view action) {
    const auto it = std::ranges::find_if(
        rig.rows, [&](const SubmitAuditRow& row) { return row.action == action; });
    return it == rig.rows.end() ? nullptr : &*it;
}

constexpr const char* kCircuitTransitions = "yuzu_server_outbound_circuit_transitions_total";
constexpr const char* kCircuitSignals = "yuzu_server_outbound_circuit_signals_total";
constexpr const char* kCircuitDeferred = "yuzu_server_outbound_circuit_deferred_total";
constexpr const char* kCircuitOpened = "outbound.request.circuit_opened";
constexpr const char* kCircuitClosed = "outbound.request.circuit_closed";

} // namespace

TEST_CASE("sender: five failures in a row open the circuit, and the rest of the queue is left "
          "unclaimed",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    queue_requests(rig, 7);
    rig.transport.result = definite(503, "{}");
    CHECK(rig.tick() == 5);
    CHECK(rig.transport.sends == 5);
    CHECK(rig.backend.settles.size() == 5);
    CHECK(rig.circuit->counts().open == 1);
    // The two requests behind the open circuit were neither claimed nor given back.
    CHECK(rig.backend.queue.size() == 2);
    CHECK(rig.backend.releases.empty());
    // The claim loop gave the claim no connection to leave out until the circuit opened.
    REQUIRE(rig.wrapped.excluded_seen.size() == 6);
    for (std::size_t i = 0; i < 5; ++i)
        CHECK(rig.wrapped.excluded_seen[i].empty());
    CHECK(rig.wrapped.excluded_seen[5] == std::vector<std::int64_t>{7});
    // Nothing more is claimed while the window runs.
    rig.clock += 29s;
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 5);
    // The counters and the one audit row of the opening.
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 1.0);
    CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 5.0);
    CHECK(rig.counter(kCircuitDeferred) == 0.0);
    CHECK(rig.metrics.serialize().find(
              "yuzu_server_outbound_circuit_connections{state=\"open\"} 1") != std::string::npos);
    REQUIRE(rows_with(rig, kCircuitOpened) == 1);
    const auto* row = first_row(rig, kCircuitOpened);
    CHECK(row->result == "recorded");
    CHECK(row->principal == "system:outbound-sender");
    CHECK(row->target_id == kId);
    CHECK(row->detail.find("connection=7 ") != std::string::npos);
    CHECK(row->detail.find("from=closed to=open failures=5 open_seconds=30") != std::string::npos);
}

TEST_CASE("sender: four failures do not open the circuit", "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 4);
    CHECK(rig.transport.sends == 4);
    CHECK(rig.circuit->counts().open == 0);
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 0.0);
    CHECK(rows_with(rig, kCircuitOpened) == 0);
}

TEST_CASE("sender: a claim that reaches an open circuit is given back unsent, with no attempt",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    REQUIRE(rig.circuit->counts().open == 1);
    const auto intents = std::ranges::count(rig.log, "intent");
    const auto intent_rows = rows_with(rig, "outbound.request.send_intent");
    const auto reads = rig.backend.connection_reads;
    const auto opens = rig.backend.credential_opens;
    const auto settles = rig.backend.settles.size();

    // The circuit opened after the claim loop read its list: the claim reaches the check.
    rig.wrapped.honour = false;
    rig.clock += 10s;
    queue_requests(rig, 1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 5);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK(rig.backend.releases[0].delay == 20s); // the 20 s of the window left
    CHECK_FALSE(rig.backend.releases[0].audit_owed);
    // Nothing was read, opened, written or sent for it.
    CHECK(rig.backend.connection_reads == reads);
    CHECK(rig.backend.credential_opens == opens);
    CHECK(std::ranges::count(rig.log, "intent") == intents);
    CHECK(rows_with(rig, "outbound.request.send_intent") == intent_rows);
    CHECK(rig.backend.settles.size() == settles);
    CHECK(rig.counter(kCircuitDeferred) == 1.0);
}

TEST_CASE("sender: a throttled answer is neither a failure nor a success",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    SECTION("it does not reset a run of failures") {
        send_failures(rig, 4);
        rig.transport.result = definite(429, "{}");
        queue_requests(rig, 1);
        rig.tick();
        rig.clock += 10s; // the throttle holds the connection for 5 s
        CHECK(rig.circuit->counts().open == 0);
        CHECK(rig.counter(kCircuitSignals, "signal", "neutral") == 1.0);
        send_failures(rig, 1);
        CHECK(rig.circuit->counts().open == 1);
        CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 5.0);
    }
    SECTION("it is not counted as a failure") {
        rig.transport.result = definite(429, "{}");
        for (int i = 0; i < 10; ++i) {
            queue_requests(rig, 1);
            CHECK(rig.tick() == 1);
            rig.clock += 10s;
        }
        CHECK(rig.transport.sends == 10);
        CHECK(rig.circuit->counts().open == 0);
        CHECK(rig.circuit->tracked() == 0);
        CHECK(rig.counter(kCircuitSignals, "signal", "neutral") == 10.0);
        CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 0.0);
    }
}

TEST_CASE(
    "sender: an answer other than a throttle or a 5xx is a success and ends a run of failures",
    "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 4);
    CHECK(rig.circuit->tracked() == 1);
    rig.transport.result = definite(404, "{}"); // the vendor answered: the path works
    queue_requests(rig, 1);
    rig.tick();
    CHECK(rig.circuit->tracked() == 0);
    CHECK(rig.counter(kCircuitSignals, "signal", "success") == 1.0);
    send_failures(rig, 4);
    CHECK(rig.circuit->counts().open == 0);
    send_failures(rig, 1);
    CHECK(rig.circuit->counts().open == 1);
}

TEST_CASE("sender: a transport that throws counts as a failure",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    rig.transport.throws = true;
    queue_requests(rig, 5);
    CHECK(rig.tick() == 5);
    CHECK(rig.transport.sends == 5);
    CHECK(rig.circuit->counts().open == 1);
    CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 5.0);
    REQUIRE(rig.backend.settles.size() == 5);
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
}

TEST_CASE("sender: after the window one trial goes out, and a success closes the circuit",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    REQUIRE(rig.circuit->counts().open == 1);
    rig.clock += 29s;
    queue_requests(rig, 3);
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 5);
    rig.clock += 1s; // 30 s since it opened
    rig.transport.result = definite(201);
    CHECK(rig.tick() == 3); // the trial, then the two behind it: the circuit is closed again
    CHECK(rig.transport.sends == 8);
    CHECK(rig.circuit->counts().open == 0);
    CHECK(rig.circuit->counts().half_open == 0);
    CHECK(rig.circuit->tracked() == 0);
    CHECK(rig.counter(kCircuitTransitions, "to", "half_open") == 1.0);
    CHECK(rig.counter(kCircuitTransitions, "to", "closed") == 1.0);
    REQUIRE(rows_with(rig, kCircuitClosed) == 1);
    CHECK(first_row(rig, kCircuitClosed)->detail.find("from=half_open to=closed") !=
          std::string::npos);
    CHECK(rig.metrics.serialize().find(
              "yuzu_server_outbound_circuit_connections{state=\"open\"} 0") != std::string::npos);
}

TEST_CASE("sender: a failed trial opens the circuit again for twice as long, one trial per window",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    REQUIRE(rig.transport.sends == 5);
    rig.clock += 30s;
    queue_requests(rig, 4);
    CHECK(rig.tick() == 1); // exactly one trial
    CHECK(rig.transport.sends == 6);
    CHECK(rig.circuit->counts().open == 1);
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 2.0);
    // The second opening is inside the audit window of the first: a counter, no second row.
    CHECK(rows_with(rig, kCircuitOpened) == 1);
    rig.clock += 59s;
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 6);
    rig.clock += 1s; // 60 s
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 7);
    rig.clock += 119s;
    CHECK(rig.tick() == 0); // the third window is 120 s
    CHECK(rig.transport.sends == 7);
    rig.clock += 1s;
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 8);
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 4.0);
    CHECK(rig.counter(kCircuitTransitions, "to", "half_open") == 3.0);
    // Every request that was claimed was one of the trials: none was burned in between.
    CHECK(rig.backend.queue.size() == 1);
    CHECK(rig.backend.releases.empty());
}

TEST_CASE("sender: a second claim during a trial is told to wait",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    rig.clock += 30s;
    queue_requests(rig, 1);
    rig.transport.result = definite(201);
    CircuitAdmission::Kind other = CircuitAdmission::Kind::Untracked;
    std::chrono::milliseconds wait{0};
    rig.backend.on_intent = [&] {
        // Runs inside the trial's intent insert: the trial is in flight.
        const auto second = rig.circuit->admit(CircuitKey{7, 77}, rig.clock);
        other = second.kind;
        wait = second.wait;
    };
    CHECK(rig.tick() == 1);
    CHECK(other == CircuitAdmission::Kind::Deferred);
    CHECK(wait == 5000ms);
}

TEST_CASE("sender: a trial that is held before the send gives its slot back",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    rig.clock += 30s;
    rig.backend.conn->paused = true;
    queue_requests(rig, 1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 5);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].reason == "connection_paused");
    // Held, not failed: the circuit is half open and the slot is free.
    CHECK(rig.circuit->counts().half_open == 1);
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 1.0);
    rig.backend.conn->paused = false;
    rig.transport.result = definite(201);
    queue_requests(rig, 1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 6); // the next claim is the next trial, not a wait of 5 s
    CHECK(rig.circuit->counts().half_open == 0);
    CHECK(rig.circuit->tracked() == 0);
}

TEST_CASE("sender: a trial that is not sent after its intent gives its slot back, not a failure",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    rig.clock += 30s;
    // The pre-send recheck fails after the intent: nothing is sent, the claim is left to expire.
    rig.backend.on_intent = [&] {
        rig.leader = false;
    };
    queue_requests(rig, 1);
    rig.tick();
    CHECK(rig.transport.sends == 5);
    CHECK(rig.counter(kCircuitTransitions, "to", "open") == 1.0); // no new opening
    rig.backend.on_intent = nullptr;
    rig.leader = true;
    rig.transport.result = definite(201);
    queue_requests(rig, 1);
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 6);
    CHECK(rig.circuit->tracked() == 0);
}

TEST_CASE("sender: a request that is claimed under a newer leader term finds the circuit empty",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    REQUIRE(rig.circuit->counts().open == 1);
    // The store leaves the open connection out of the claim, as it does in production
    // (`honour` stays true). Under the same term the request waits.
    rig.transport.result = definite(201);
    queue_requests(rig, 1);
    CHECK(rig.tick() == 0);
    CHECK(rig.wrapped.excluded_seen.back() == std::vector<std::int64_t>{7});
    // The leader term changes and no worker pass saw the loss: the claim loop itself empties the
    // breaker, so the list is empty and the request is claimed and sent.
    rig.fence = LeaderFence{"server_background_leader", 78};
    CHECK(rig.tick() == 1);
    CHECK(rig.wrapped.excluded_seen.back().empty());
    CHECK(rig.transport.sends == 6); // sent although 30 s have not passed
    CHECK(rig.circuit->counts().open == 0);
    CHECK(rig.metrics.serialize().find(
              "yuzu_server_outbound_circuit_connections{state=\"open\"} 0") != std::string::npos);
}

TEST_CASE("sender: losing leadership empties the breaker and reads 0 on its gauge",
          "[outbound_sender][outbound_breaker]") {
    BreakerRig rig;
    send_failures(rig, 5);
    REQUIRE(rig.circuit->counts().open == 1);
    REQUIRE(rig.metrics.serialize().find(
                "yuzu_server_outbound_circuit_connections{state=\"open\"} 1") != std::string::npos);
    // run() on a replica that is not the leader: the worker clears the table, then the stop
    // function (asked three times: the loop, the idle wait, the idle wait again) ends it.
    rig.leader = false;
    std::atomic<int> asked{0};
    rig.stop_fn = [&] {
        return asked.fetch_add(1) >= 2;
    };
    rig.sender->run();
    CHECK(rig.circuit->tracked() == 0);
    CHECK(rig.circuit->counts().open == 0);
    CHECK(rig.metrics.serialize().find(
              "yuzu_server_outbound_circuit_connections{state=\"open\"} 0") != std::string::npos);
    CHECK(rig.transport.sends == 5);
}

TEST_CASE("sender[security]: no secret, title, wire key or vendor text reaches a circuit log line, "
          "audit row or metric",
          "[outbound_sender][outbound_breaker][security]") {
    std::ostringstream log;
    auto logger = std::make_shared<spdlog::logger>(
        "outbound_circuit_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
    logger->set_level(spdlog::level::trace);
    const auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    BreakerRig rig;
    rig.transport.result =
        definite(503, std::string{R"({"id":"abc","msg":")"} + kVendorText + "\"}");
    queue_requests(rig, 5);
    rig.tick(); // opens
    rig.clock += 30s;
    queue_requests(rig, 1);
    rig.tick(); // a failed trial: opens again
    rig.clock += 60s;
    rig.transport.result = definite(201, R"({"id":"abc"})");
    queue_requests(rig, 1);
    rig.tick(); // closes
    spdlog::set_default_logger(previous);
    logger->flush();
    REQUIRE(rows_with(rig, kCircuitOpened) == 1);
    REQUIRE(rows_with(rig, kCircuitClosed) == 1);
    const auto wire_key = derive_wire_key(kId, 1);
    REQUIRE(wire_key.has_value());
    std::string text = log.str() + rig.metrics.serialize();
    for (const auto& row : rig.rows)
        text += row.principal + "|" + row.action + "|" + row.result + "|" + row.target_id + "|" +
                row.detail + "\n";
    CHECK(text.find("circuit open after 5 consecutive failures") != std::string::npos);
    CHECK(text.find("circuit open again after a failed trial") != std::string::npos);
    CHECK(text.find("circuit closed after a successful trial") != std::string::npos);
    CHECK(text.find(kSecret) == std::string::npos);
    CHECK(text.find(kTitle) == std::string::npos);
    CHECK(text.find(kVendorText) == std::string::npos);
    CHECK(text.find(*wire_key) == std::string::npos);
    CHECK(text.find("alice") == std::string::npos);
}

TEST_CASE("sender: the circuit metrics are seeded at zero before any tick",
          "[outbound_sender][outbound_breaker][metrics]") {
    Rig rig;
    // Read from the serialised registry, never through counter()/gauge(): a lookup creates a
    // missing series at 0, so it would pass with the seed call deleted.
    const std::string text = rig.metrics.serialize();
    for (const char* to : {"open", "half_open", "closed"})
        CHECK(text.find(std::string{kCircuitTransitions} + "{to=\"" + to + "\"} 0") !=
              std::string::npos);
    for (const char* signal : {"failure", "success", "neutral"})
        CHECK(text.find(std::string{kCircuitSignals} + "{signal=\"" + signal + "\"} 0") !=
              std::string::npos);
    CHECK(text.find(std::string{kCircuitDeferred} + " 0") != std::string::npos);
    for (const char* state : {"open", "half_open"})
        CHECK(text.find(std::string{"yuzu_server_outbound_circuit_connections{state=\""} + state +
                        "\"} 0") != std::string::npos);
}

TEST_CASE("sender: with no breaker every send goes out and nothing is counted",
          "[outbound_sender][outbound_breaker]") {
    Rig rig;
    SenderDeps deps{rig.backend,
                    rig.catalogue,
                    rig.transport,
                    rig.authority,
                    [&rig](const SubmitAuditRow& row) {
                        rig.rows.push_back(row);
                        return true;
                    },
                    [&rig] { return rig.fence; },
                    [&rig] { return rig.leader; },
                    [&rig] { return rig.stop.load(); },
                    [&rig] { return rig.clock; },
                    {},
                    &rig.metrics,
                    JitterFn{[](std::int64_t ceiling) {
                        return ceiling;
                    }},
                    0ms,
                    1,
                    nullptr};
    OutboundSender sender{std::move(deps)};
    rig.transport.result = definite(503, "{}");
    rig.backend.queue.clear();
    for (int i = 0; i < 8; ++i)
        rig.backend.queue.push_back(rig.record());
    CHECK(sender.tick() == 8);
    CHECK(rig.transport.sends == 8);
    CHECK(rig.counter(kCircuitSignals, "signal", "failure") == 0.0);
}

// --- the check of a class C mutation ------------------------------------------------------------

namespace {

constexpr std::int64_t kYear2100Ms = 4'102'444'800'000;
constexpr const char* kProbesMetricName = "yuzu_server_outbound_probes_total";

std::string key_of(std::int32_t generation = 1) {
    return *derive_wire_key(kId, generation);
}

/// A claimed check of a class C mutation of the probe pack: the claim is the check's, with its
/// deadline, and `checks_before` checks already sent.
RequestRecord check_of(const Rig& rig, const std::string& mutation = "create_record",
                       int checks_before = 0) {
    RequestRecord r = rig.pack_record("probe_api", mutation);
    r.claim_is_probe = true;
    r.probe_deadline_ms = kYear2100Ms;
    r.probe_checks = checks_before;
    return r;
}

/// `{"result":[{"ref":<key>[,"id":<record>]}, ...]}` with one element per entry; an empty entry
/// list is `{"result":[]}`.
std::string rows_of(const std::vector<std::string>& elements, const std::string& extra = "") {
    std::string out = "{" + extra + "\"result\":[";
    for (std::size_t i = 0; i < elements.size(); ++i)
        out += (i ? "," : "") + elements[i];
    return out + "]}";
}

std::string element(const std::string& key, const std::string& record = "") {
    return "{\"ref\":\"" + key + "\"" + (record.empty() ? "" : ",\"id\":\"" + record + "\"") + "}";
}

SendResult cut_200() {
    SendResult r;
    r.core.outcome = SendOutcome::EffectAssumed;
    r.core.reason = OutcomeReason::SuccessTruncated;
    r.core.status = 200;
    r.core.response_body = R"({"result":[{"ref":")";
    return r;
}

SendResult over_cap_200() {
    SendResult r;
    r.core.outcome = SendOutcome::EffectAssumed;
    r.core.reason = OutcomeReason::SuccessOverCap;
    r.core.status = 200;
    return r;
}

SendResult not_sent_result() {
    SendResult r;
    r.core.outcome = SendOutcome::NotSent;
    r.core.reason = OutcomeReason::DestinationUnresolved;
    return r;
}

SendResult lost_response() {
    SendResult r;
    r.core.outcome = SendOutcome::Ambiguous;
    r.core.reason = OutcomeReason::DeadlineExceeded;
    return r;
}

/// The outcome row of a check, as the sender wrote it.
const SubmitAuditRow* outcome_row(const Rig& rig) {
    for (const auto& r : rig.rows) {
        if (r.action == "outbound.request.outcome")
            return &r;
    }
    return nullptr;
}

} // namespace

TEST_CASE("sender: a check sends the read its mutation names, with the same wire key and no "
          "variables",
          "[outbound_sender][outbound_probe]") {
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.transport.result = definite(200, rows_of({element(key_of())}));
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->method == "GET");
    CHECK(rig.transport.seen->body.empty());
    CHECK(rig.transport.seen->url.starts_with("https://records.example.com:443/a/b/api/records"));
    CHECK(rig.transport.seen->url.find(key_of()) != std::string::npos);
    CHECK(rig.transport.seen->url.find(kTitle) == std::string::npos);
    CHECK(rig.transport.seen->url.find(kId) == std::string::npos);
    // The credential is the connection's, as for a send.
    CHECK(header_value(*rig.transport.seen, "Authorization") != "");
    // Its intent carries no settle delay, and its audit rows say it is a check.
    REQUIRE(rig.backend.intent_delays.size() == 1);
    CHECK_FALSE(rig.backend.intent_delays[0].has_value());
    REQUIRE_FALSE(rig.rows.empty());
    CHECK(rig.rows[0].action == "outbound.request.send_intent");
    CHECK(rig.rows[0].detail.find(" probe=true") != std::string::npos);
    CHECK(rig.rows[0].detail.find("definition=create_record") != std::string::npos);
    // No wire key, title or vendor text in any row or metric.
    for (const auto& r : rig.rows)
        CHECK(r.detail.find(key_of()) == std::string::npos);
    CHECK(rig.metrics.serialize().find(key_of()) == std::string::npos);
}

TEST_CASE("sender: the table of a check's answers, row by row, and none ends in a state that "
          "sends the mutation again",
          "[outbound_sender][outbound_probe]") {
    struct Case {
        const char* name;
        std::string mutation;
        SendResult answer;
        S to;
        ProbeStep step;
        std::string reason;
        bool duplicate;
        std::optional<std::string> reference;
    };
    const std::string k = key_of();
    const std::string other = "someone-else";
    const std::string upper = [&] {
        std::string u = k;
        std::ranges::transform(u, u.begin(),
                               [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
        return u;
    }();
    const std::string long_id(300, 'x');
    const std::vector<Case> cases{
        {"one row", "create_record", definite(200, rows_of({element(k)})), S::Delivered,
         ProbeStep::End, "probe_found", false, std::nullopt},
        {"one row and its reference", "create_ref", definite(200, rows_of({element(k, "rec-1")})),
         S::Delivered, ProbeStep::End, "probe_found", false, std::string{"rec-1"}},
        {"one row, the reference is not there", "create_ref", definite(200, rows_of({element(k)})),
         S::Delivered, ProbeStep::End, "probe_found_reference_unknown", false, std::nullopt},
        {"one row, the reference is too long for its column", "create_ref",
         definite(200, rows_of({element(k, long_id)})), S::Delivered, ProbeStep::End,
         "probe_found_reference_unknown", false, std::nullopt},
        {"none", "create_record", definite(200, rows_of({})), S::NeedsResolution, ProbeStep::End,
         "probe_found_none", false, std::nullopt},
        {"many", "create_record", definite(200, rows_of({element(k), element(k)})),
         S::NeedsResolution, ProbeStep::End, "probe_found_many", true, std::nullopt},
        // Rows of other requests are never a finding.
        {"a row of another request", "create_record", definite(200, rows_of({element(other)})),
         S::NeedsResolution, ProbeStep::Again, "probe_retry", false, std::nullopt},
        {"our row among other rows", "create_record",
         definite(200, rows_of({element(k), element(other)})), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"an upper-cased key", "create_record", definite(200, rows_of({element(upper)})),
         S::NeedsResolution, ProbeStep::Again, "probe_retry", false, std::nullopt},
        // An answer that is not a complete, checked list.
        {"a cut 200", "create_record", cut_200(), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"an over-cap 200", "create_record", over_cap_200(), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a 204", "create_record", definite(204, ""), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a 206", "create_record", definite(206, rows_of({element(k)})), S::NeedsResolution,
         ProbeStep::Again, "probe_retry", false, std::nullopt},
        {"a 404", "create_record", definite(404, "{}"), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a bare object", "create_record", definite(200, "{\"ref\":\"" + k + "\"}"),
         S::NeedsResolution, ProbeStep::Again, "probe_retry", false, std::nullopt},
        {"a 503", "create_record", definite(503, "{}"), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a lost response", "create_record", lost_response(), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"not sent", "create_record", not_sent_result(), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a 401", "create_record", definite(401, "{}"), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        {"a 429", "create_record", definite(429, "{}"), S::NeedsResolution, ProbeStep::Again,
         "probe_retry", false, std::nullopt},
        // An error field beside an empty list: without a rule that refuses it the list is empty
        // and the answer is none (the request waits for an operator, nothing is sent again); with
        // the rule it decides nothing.
        {"an error field beside an empty list", "create_record",
         definite(200, rows_of({}, "\"error\":\"backend down\",")), S::NeedsResolution,
         ProbeStep::End, "probe_found_none", false, std::nullopt},
        {"an error field beside an empty list, with a rule that refuses it", "create_strict",
         definite(200, rows_of({}, "\"error\":\"backend down\",")), S::NeedsResolution,
         ProbeStep::Again, "probe_retry", false, std::nullopt},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        rig.backend.queue = {check_of(rig, c.mutation)};
        rig.transport.result = c.answer;
        CHECK(rig.tick() == 1);
        // One request, and it is the check: a GET. The mutation is never sent.
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK(rig.transport.seen->method == "GET");
        CHECK(rig.backend.releases.empty());
        REQUIRE(rig.backend.settles.size() == 1);
        const auto& settle = rig.backend.settles[0];
        CHECK(settle.to == c.to);
        CHECK(settle.probe == c.step);
        CHECK(settle.reason == c.reason);
        CHECK(settle.result == c.reason);
        CHECK(settle.duplicate_found == c.duplicate);
        CHECK(settle.external_ref == c.reference);
        // A check never moves a request to a state that can send it again.
        CHECK(settle.to != S::RetryWait);
        CHECK(settle.to != S::Dead);
        CHECK(settle.to != S::Pending);
        CHECK(settle.delay == 0s);
        if (c.step == ProbeStep::Again)
            CHECK(settle.probe_delay >= 1s);
        else
            CHECK(settle.probe_delay == 0s);
        // The outcome row says it is a check, and its finding when it has one.
        const auto* out = outcome_row(rig);
        REQUIRE(out != nullptr);
        CHECK(out->detail.find(" probe=true") != std::string::npos);
        CHECK(out->detail.find("definition=" + c.mutation) != std::string::npos);
    }
}

TEST_CASE("sender: a check's backoff counts the checks made, and a 401, a 429 and a Retry-After "
          "hold as for a send",
          "[outbound_sender][outbound_probe]") {
    {
        Rig rig;
        rig.backend.queue = {check_of(rig, "create_record", 0)};
        rig.transport.result = definite(503, "{}");
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].probe_delay == kBackoffBase);
    }
    {
        // Two checks already made: the third waits as the third attempt of a send would, whatever
        // the mutation's own attempt number is.
        Rig rig;
        auto record = check_of(rig, "create_record", 2);
        record.attempt_no = 9;
        rig.backend.queue = {record};
        rig.transport.result = definite(503, "{}");
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].probe_delay == kBackoffBase * 4);
    }
    {
        // A refused credential: the check waits and the connection waits, as for a send.
        Rig rig(0ms, 1, false);
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = definite(401, "{}");
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::NeedsResolution);
        CHECK(rig.backend.settles[0].probe == ProbeStep::Again);
        CHECK(rig.backend.settles[0].probe_delay == kAuthHold);
    }
    {
        // A throttle: the check asks again and the quota group is held.
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = definite(429, "{}");
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].to == S::NeedsResolution);
        CHECK(rig.backend.settles[0].probe == ProbeStep::Again);
        CHECK(rig.counter("yuzu_server_outbound_throttled_total") == 1.0);
        CHECK(rig.counter("yuzu_server_outbound_quota_group_holds_total") == 1.0);
    }
    {
        // A Retry-After above the backoff is the floor.
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = definite(503, "{}");
        rig.transport.result.core.response_headers = {{"Retry-After", "120"}};
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].probe_delay == 120s);
    }
}

TEST_CASE("sender: a budget kept per definition counts a check under its own definition",
          "[outbound_sender][quota][outbound_probe]") {
    const auto check = [](const Rig& rig) {
        RequestRecord r = rig.pack_record("probe_def_api", "create_record");
        r.claim_is_probe = true;
        r.probe_deadline_ms = kYear2100Ms;
        return r;
    };
    Rig rig;
    // The mutation's budget is spent.
    rig.backend.queue = {rig.pack_record("probe_def_api", "create_record")};
    rig.transport.result = budget_answer(201, "0", 600s);
    rig.tick();
    REQUIRE(rig.transport.sends == 1);
    // Its check has a budget of its own, and this answer spends it.
    rig.backend.queue.push_back(check(rig));
    rig.transport.result = budget_answer(503, "0", 600s);
    rig.tick();
    REQUIRE(rig.transport.sends == 2);
    // The next check waits, with its check still open.
    rig.backend.queue.push_back(check(rig));
    rig.tick();
    CHECK(rig.transport.sends == 2);
    REQUIRE_FALSE(rig.backend.releases.empty());
    CHECK(rig.backend.releases.back().to == S::NeedsResolution);
    CHECK_FALSE(rig.backend.releases.back().probe_end);
}

TEST_CASE("map_probe_result: the table, with no row that ends in retry_wait, dead or pending",
          "[outbound_sender][outbound_probe]") {
    using F = ProbeFinding;
    const auto input_of = [](C outcome, std::optional<F> finding) {
        ProbeResultInput in;
        in.outcome = outcome;
        in.finding = finding;
        return in;
    };
    // One: delivered.
    auto one = map_probe_result(input_of(C::Delivered, F::One), kCeiling);
    CHECK(one.spec.to == S::Delivered);
    CHECK(one.spec.probe == ProbeStep::End);
    CHECK(one.spec.reason == "probe_found");
    CHECK_FALSE(one.spec.external_ref.has_value());
    // A reference that was read is kept; one that could not be read, or does not fit, is not.
    auto with_ref = input_of(C::Delivered, F::One);
    with_ref.reference = "rec-1";
    CHECK(map_probe_result(with_ref, kCeiling).spec.external_ref ==
          std::optional<std::string>{"rec-1"});
    auto fault = with_ref;
    fault.reference = std::nullopt;
    fault.reference_fault = true;
    auto fault_out = map_probe_result(fault, kCeiling);
    CHECK(fault_out.spec.to == S::Delivered);
    CHECK(fault_out.spec.reason == "probe_found_reference_unknown");
    CHECK_FALSE(fault_out.spec.external_ref.has_value());
    auto too_long = with_ref;
    too_long.reference = std::string(kMaxExternalRefBytes + 1, 'x');
    CHECK(map_probe_result(too_long, kCeiling).spec.reason == "probe_found_reference_unknown");
    auto at_bound = with_ref;
    at_bound.reference = std::string(kMaxExternalRefBytes, 'x');
    CHECK(map_probe_result(at_bound, kCeiling).spec.reason == "probe_found");
    // Many: the check ends, duplicate_found is set.
    auto many = map_probe_result(input_of(C::Delivered, F::Many), kCeiling);
    CHECK(many.spec.to == S::NeedsResolution);
    CHECK(many.spec.probe == ProbeStep::End);
    CHECK(many.spec.reason == "probe_found_many");
    CHECK(many.spec.duplicate_found);
    // None: the check ends and an operator decides.
    auto none = map_probe_result(input_of(C::Delivered, F::None), kCeiling);
    CHECK(none.spec.to == S::NeedsResolution);
    CHECK(none.spec.probe == ProbeStep::End);
    CHECK(none.spec.reason == "probe_found_none");
    CHECK_FALSE(none.spec.duplicate_found);
    // A finding with an outcome other than Delivered is no finding: the check asks again.
    for (const auto outcome :
         {C::Rejected, C::AuthFailed, C::Throttled, C::Ambiguous, C::EffectAssumed, C::NoEffect,
          C::ReadFailed, C::JobStarted, C::kCount}) {
        for (const auto finding : {F::None, F::One, F::Many}) {
            INFO(static_cast<int>(outcome) << "/" << static_cast<int>(finding));
            const auto mapped = map_probe_result(input_of(outcome, finding), kCeiling);
            CHECK(mapped.spec.probe == ProbeStep::Again);
            CHECK(mapped.spec.reason == "probe_retry");
            CHECK_FALSE(mapped.spec.duplicate_found);
        }
    }
    // Every outcome, with and without a finding, settles in needs_resolution or delivered.
    for (std::uint8_t i = 0; i <= static_cast<std::uint8_t>(C::kCount) + 1; ++i) {
        for (const std::optional<F> finding :
             {std::optional<F>{}, std::optional<F>{F::None}, std::optional<F>{F::One},
              std::optional<F>{F::Many}}) {
            const auto mapped = map_probe_result(input_of(static_cast<C>(i), finding), kCeiling);
            CHECK((mapped.spec.to == S::NeedsResolution || mapped.spec.to == S::Delivered));
            CHECK(mapped.spec.delay == 0s);
            CHECK(mapped.spec.probe != ProbeStep::None);
            CHECK(mapped.spec.probe != ProbeStep::Open);
        }
    }
    // Waits: the backoff of the checks made, a Retry-After as the floor, a 401's hold, a throttle.
    auto wait = input_of(C::ReadFailed, std::nullopt);
    CHECK(map_probe_result(wait, kCeiling).spec.probe_delay == kBackoffBase);
    wait.checks_before = 3;
    CHECK(map_probe_result(wait, kCeiling).spec.probe_delay == kBackoffBase * 8);
    wait.checks_before = 60;
    CHECK(map_probe_result(wait, kCeiling).spec.probe_delay == kBackoffCap);
    wait.retry_after = stated(300s);
    CHECK(map_probe_result(wait, kCeiling).spec.probe_delay == 900s);
    auto auth = map_probe_result(input_of(C::AuthFailed, std::nullopt), kCeiling);
    CHECK(auth.spec.probe_delay == kAuthHold);
    CHECK(auth.pacer_hold == kAuthHold);
    CHECK_FALSE(auth.throttled);
    auto throttled = input_of(C::Throttled, std::nullopt);
    throttled.retry_after = stated(300s);
    const auto throttle = map_probe_result(throttled, kCeiling);
    CHECK(throttle.throttled);
    CHECK(throttle.spec.probe == ProbeStep::Again);
    CHECK(throttle.spec.probe_delay == 300s);
    CHECK(throttle.group_hold == 300s);
    CHECK(throttle.pacer_hold == 0s);
    // A wait beyond the horizon does not end the check: only its deadline does.
    auto beyond = input_of(C::Throttled, std::nullopt);
    beyond.retry_after = stated(400000s, true);
    const auto beyond_out = map_probe_result(beyond, kCeiling);
    // A throttle with no Retry-After waits by the count of checks made, and so does the group.
    auto counted = input_of(C::Throttled, std::nullopt);
    counted.checks_before = 3;
    CHECK(map_probe_result(counted, kCeiling).spec.probe_delay == kBackoffBase * 8);
    CHECK(map_probe_result(counted, kCeiling).group_hold == kBackoffBase * 8);
    CHECK(beyond_out.spec.to == S::NeedsResolution);
    CHECK(beyond_out.spec.probe == ProbeStep::Again);
    // Never longer than the store takes, or the settle would be refused.
    CHECK(beyond_out.spec.probe_delay == kMaxProbeDelay);
    CHECK(beyond_out.group_hold <= kRetryAfterHorizonCap);
}

TEST_CASE("sender: a check's outcome row and the reconciler's row for the same columns agree",
          "[outbound_sender][outbound_probe]") {
    struct Case {
        const char* name;
        std::string mutation;
        SendResult answer;
        const char* tail; ///< what the row says about the check
        const char* result;
    };
    const std::string k = key_of();
    const std::vector<Case> cases{
        {"one", "create_record", definite(200, rows_of({element(k)})), " probe=true finding=one",
         "success"},
        {"one, reference not read", "create_ref", definite(200, rows_of({element(k)})),
         " probe=true finding=one", "recorded"},
        {"none", "create_record", definite(200, rows_of({})), " probe=true finding=none",
         "recorded"},
        {"many", "create_record", definite(200, rows_of({element(k), element(k)})),
         " probe=true finding=many", "recorded"},
        {"no answer", "create_record", definite(503, "{}"), " probe=true", "recorded"},
    };
    for (const auto& c : cases) {
        INFO(c.name);
        Rig rig;
        rig.backend.queue = {check_of(rig, c.mutation)};
        rig.transport.result = c.answer;
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        const auto& settle = rig.backend.settles[0];
        const auto* sent = outcome_row(rig);
        REQUIRE(sent != nullptr);
        CHECK(sent->result == c.result);
        CHECK(sent->detail.find(c.tail) != std::string::npos);
        // The same columns, rebuilt as the reconciler reads them.
        RequestRecord stored = rig.pack_record("probe_api", c.mutation);
        stored.state = settle.to;
        stored.outcome_reason = settle.reason;
        stored.external_ref = settle.external_ref;
        stored.attempt_no = 1;
        const auto rebuilt = build_outcome_row(stored);
        REQUIRE(rebuilt.has_value());
        CHECK(rebuilt->result == sent->result);
        CHECK(rebuilt->detail == sent->detail + " reconciled=true");
    }
    // A send's row carries neither.
    Rig plain;
    plain.tick();
    const auto* send_row = outcome_row(plain);
    REQUIRE(send_row != nullptr);
    CHECK(send_row->detail.find("probe=") == std::string::npos);
    CHECK(send_row->detail.find("finding=") == std::string::npos);
}

TEST_CASE("sender: every exit before a check's send gives the claim back to needs_resolution, "
          "never to retry_wait or dead",
          "[outbound_sender][outbound_probe]") {
    struct Row {
        const char* name;
        std::function<void(Rig&)> arrange;
        bool hold;
        const char* reason; ///< a hold: the reason text; a denial: the refusal's name
    };
    const std::vector<Row> rows{
        {"submitter denied", [](Rig& r) { r.authority.verdict = AuthorityVerdict::Denied; }, false,
         "submitter_not_permitted"},
        {"authority cannot tell", [](Rig& r) { r.authority.verdict = AuthorityVerdict::Unknown; },
         true, "authority_unavailable"},
        {"authority throws", [](Rig& r) { r.authority.throws = true; }, true, "internal_error"},
        {"connection removed",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::NotFound); }, false,
         "connection_removed"},
        {"connection store error",
         [](Rig& r) { r.backend.conn = std::unexpected(ConnectionError::DbError); }, true,
         "store_unavailable"},
        {"paused", [](Rig& r) { r.backend.conn->paused = true; }, true, "connection_paused"},
        {"the mutation is not allowed",
         [](Rig& r) {
             r.backend.conn->spec.allowed = {{"probe_api", "find_record"}};
         },
         false, "definition_not_allowed"},
        {"pack changed", [](Rig& r) { r.backend.queue[0].pack_digest_hex = std::string(64, '0'); },
         false, "pack_changed"},
        {"the mutation is not class C",
         [](Rig& r) {
             r.backend.queue[0] = r.pack_record("example_api", "create_record");
             r.backend.queue[0].claim_is_probe = true;
             r.backend.queue[0].probe_deadline_ms = kYear2100Ms;
         },
         false, "definition_not_shipped"},
        {"the mutation is gone",
         [](Rig& r) {
             r.backend.queue[0].definition_id = "gone";
             r.backend.conn->spec.allowed.push_back({"probe_api", "gone"});
         },
         false, "definition_not_shipped"},
        {"the connection does not fit the row",
         [](Rig& r) { r.backend.conn->spec.host = "10.0.0.1"; }, false, "connection_invalid"},
        {"the credential cannot be opened",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialUnavailable; }, true,
         "credential_unavailable"},
        {"the credential is not the one sealed",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialMismatch; }, false,
         "credential_mismatch"},
        {"the intent audit row cannot be stored", [](Rig& r) { r.audit_ok = false; }, true,
         "audit_unavailable"},
        {"the check carries no deadline",
         [](Rig& r) { r.backend.queue[0].probe_deadline_ms = std::nullopt; }, true,
         "internal_error"},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        row.arrange(rig);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 0);
        CHECK(rig.backend.settles.empty());
        CHECK(rig.backend.intent_delays.empty());
        REQUIRE(rig.backend.releases.size() == 1);
        const auto& release = rig.backend.releases[0];
        CHECK(release.to == S::NeedsResolution);
        CHECK(release.to != S::RetryWait);
        CHECK(release.to != S::Dead);
        CHECK(release.to != S::Pending);
        CHECK(release.probe_end == !row.hold);
        CHECK(release.audit_owed == !row.hold);
        if (row.hold) {
            CHECK(release.reason == row.reason);
            CHECK(release.delay == kHeldCheckDelay);
        } else {
            CHECK(release.reason == std::string{"probe_"} + row.reason);
            CHECK(release.delay == 0s);
        }
    }
}

TEST_CASE("sender: a denial of a check is audited as a check and clears its owed row",
          "[outbound_sender][outbound_probe]") {
    // Permission revoked between the send and the check.
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.authority.verdict = AuthorityVerdict::Denied;
    rig.tick();
    REQUIRE(rig.rows.size() == 1);
    CHECK(rig.rows[0].action == "outbound.request.authorization_revoked");
    CHECK(rig.rows[0].result == "denied");
    CHECK(rig.rows[0].detail.find("reason=probe_submitter_not_permitted") != std::string::npos);
    CHECK(rig.rows[0].detail.find(" probe=true") != std::string::npos);
    CHECK(rig.backend.marked.size() == 1);
    // The flag is cleared for the reason the denial stored: the check's own, behind `probe_`.
    CHECK(rig.backend.marked_reasons == std::vector<std::string>{"probe_submitter_not_permitted"});
    // The reconciler builds the same reason into the same kind of row.
    RequestRecord stored = rig.pack_record("probe_api", "create_record");
    stored.state = S::NeedsResolution;
    stored.outcome_reason = std::string{"probe_submitter_not_permitted"};
    const auto rebuilt = build_outcome_row(stored);
    REQUIRE(rebuilt.has_value());
    CHECK(rebuilt->detail.find(" probe=true") != std::string::npos);
    CHECK(rebuilt->detail.find(" finding=") == std::string::npos);
}

TEST_CASE("sender: a check refused for a credential fault is read as one neutral reason",
          "[outbound_sender][outbound_probe][security]") {
    // A denied check stores `probe_` and the refusal's name; a read shows the two credential
    // denials as the same reason, which still reads as a check that ended before it was sent. (A
    // held check, for an unavailable credential, keeps the reason it had.)
    for (const auto error :
         {ConnectionError::CredentialMismatch, ConnectionError::CredentialMissing}) {
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        rig.backend.credential_error = error;
        CHECK(rig.tick() == 1);
        REQUIRE(rig.backend.releases.size() == 1);
        const auto& stored = rig.backend.releases[0].reason;
        INFO(stored);
        CHECK(stored.starts_with("probe_credential_"));
        CHECK(neutral_outcome_reason(stored) == kNeutralProbeCredentialReason);
        CHECK(check_reason_text(neutral_outcome_reason(stored)) ==
              "the check ended before it was sent");
    }
}

TEST_CASE("sender: a held check is spaced and is given back to needs_resolution",
          "[outbound_sender][outbound_probe]") {
    Rig rig(60s);
    rig.backend.queue = {check_of(rig), check_of(rig)};
    rig.transport.result = definite(503, "{}");
    CHECK(rig.tick() == 2);
    // The first check was sent; the second was spaced: back to needs_resolution, check open.
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::NeedsResolution);
    CHECK_FALSE(rig.backend.releases[0].probe_end);
    CHECK_FALSE(rig.backend.releases[0].audit_owed);
    CHECK(rig.backend.releases[0].reason == "paced");
    CHECK(rig.backend.releases[0].delay >= 1s);
}

TEST_CASE("sender: a check request queued directly is refused and never sent",
          "[outbound_sender][outbound_probe]") {
    Rig rig;
    // A check request takes no variables, so the record is made from its mutation's.
    auto record = rig.pack_record("probe_api", "create_record");
    record.definition_id = "find_record";
    rig.backend.queue = {record};
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::Dead);
    CHECK(rig.backend.releases[0].reason == "definition_not_allowed");
    CHECK(rig.backend.releases[0].audit_owed);
    CHECK_FALSE(rig.backend.releases[0].probe_end);
    CHECK_FALSE(rig.logged("intent"));
}

TEST_CASE("sender: a job poll queued directly is refused and never sent",
          "[outbound_sender][outbound_job]") {
    Rig rig;
    // The connection allows the poll, so the refusal is the sender's own and not the connection's.
    rig.backend.conn->spec.allowed.push_back({"jobs_api", "check_job"});
    // A job poll takes no variables, so the record is made from its start's.
    auto record = rig.pack_record("jobs_api", "start_job");
    record.definition_id = "check_job";
    rig.backend.queue = {record};
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 0);
    CHECK(rig.backend.credential_opens == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::Dead);
    CHECK(rig.backend.releases[0].reason == "definition_not_allowed");
    CHECK(rig.backend.releases[0].audit_owed);
    CHECK_FALSE(rig.backend.releases[0].probe_end);
    CHECK_FALSE(rig.logged("intent"));
    CHECK(rig.backend.settles.empty());
}

TEST_CASE("sender: an exception after a check's intent asks again and never sends the mutation",
          "[outbound_sender][outbound_probe]") {
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.transport.throws = true;
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->method == "GET");
    REQUIRE(rig.backend.settles.size() == 1);
    const auto& settle = rig.backend.settles[0];
    CHECK(settle.to == S::NeedsResolution);
    CHECK(settle.probe == ProbeStep::Again);
    CHECK(settle.reason == "probe_retry");
    CHECK(settle.probe_delay >= 1s);
    CHECK(rig.backend.releases.empty());
}

TEST_CASE("sender: a check is sent with the credential the connection holds at the time of the "
          "check",
          "[outbound_sender][outbound_probe]") {
    // The credential changed between the send and the check: the check uses the new one, and an
    // empty answer still only ends the check for an operator.
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.backend.secret = "NEW-SECRET-VALUE-1";
    rig.transport.result = definite(200, rows_of({}));
    rig.tick();
    REQUIRE(rig.transport.seen.has_value());
    CHECK(header_value(*rig.transport.seen, "Authorization") == "Bearer NEW-SECRET-VALUE-1");
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].reason == "probe_found_none");
    CHECK(rig.backend.settles[0].to == S::NeedsResolution);
}

TEST_CASE("sender: a check whose outcome row cannot be stored still settles, keeps its row owed "
          "and sends nothing more",
          "[outbound_sender][outbound_probe]") {
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.fail_action = "outbound.request.outcome";
    rig.transport.result = definite(200, rows_of({}));
    CHECK(rig.tick() == 1);
    CHECK(rig.tick() == 0);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.backend.settles.size() == 1);
    CHECK(rig.backend.settles[0].probe == ProbeStep::End);
    CHECK(rig.backend.marked.empty());
}

TEST_CASE("sender: a check is counted by what it found, once, and only when its settle took effect",
          "[outbound_sender][outbound_probe][metrics]") {
    const std::string k = key_of();
    const auto count = [&](Rig& rig, const char* finding) {
        return rig.counter(kProbesMetricName, "finding", finding);
    };
    {
        // Seeded at zero before any check.
        Rig rig;
        const std::string text = rig.metrics.serialize();
        for (const char* finding : {"none", "one", "many", "undecided"})
            CHECK(text.find(std::string{kProbesMetricName} + "{finding=\"" + finding + "\"} 0") !=
                  std::string::npos);
        for (const char* label : {"connection", "definition", "pack", "request"})
            CHECK(text.find(std::string{kProbesMetricName} + "{" + label) == std::string::npos);
    }
    const struct {
        const char* label;
        SendResult answer;
    } rows[] = {{"one", definite(200, rows_of({element(k)}))},
                {"none", definite(200, rows_of({}))},
                {"many", definite(200, rows_of({element(k), element(k)}))},
                {"undecided", definite(503, "{}")}};
    for (const auto& r : rows) {
        INFO(r.label);
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = r.answer;
        rig.tick();
        for (const char* finding : {"none", "one", "many", "undecided"})
            CHECK(count(rig, finding) == (std::string{finding} == r.label ? 1.0 : 0.0));
    }
    // A stale settle is not counted.
    Rig stale;
    stale.backend.queue = {check_of(stale)};
    stale.backend.settle_result = false;
    stale.transport.result = definite(200, rows_of({}));
    stale.tick();
    for (const char* finding : {"none", "one", "many", "undecided"})
        CHECK(count(stale, finding) == 0.0);
}

TEST_CASE("sender[security]: more than one row logs one error line with ids only, and no key, "
          "reference or vendor text reaches a log",
          "[outbound_sender][outbound_probe][security]") {
    std::ostringstream log;
    auto logger = std::make_shared<spdlog::logger>(
        "outbound_sender_probe_test", std::make_shared<spdlog::sinks::ostream_sink_mt>(log));
    logger->set_level(spdlog::level::trace);
    const auto previous = spdlog::default_logger();
    spdlog::set_default_logger(logger);
    Rig rig;
    const std::string k = key_of();
    rig.backend.queue = {check_of(rig, "create_ref")};
    rig.transport.result =
        definite(200, rows_of({element(k, "REFERENCE-VALUE"), element(k, std::string{kVendorText})},
                              std::string{"\"msg\":\""} + kVendorText + "\","));
    rig.tick();
    spdlog::set_default_logger(previous);
    logger->flush();
    const std::string text = log.str();
    std::size_t errors = 0;
    for (std::size_t at = text.find("found more than one row"); at != std::string::npos;
         at = text.find("found more than one row", at + 1))
        ++errors;
    CHECK(errors == 1);
    CHECK(text.find(k) == std::string::npos);
    CHECK(text.find("REFERENCE-VALUE") == std::string::npos);
    CHECK(text.find(kVendorText) == std::string::npos);
    CHECK(text.find(kTitle) == std::string::npos);
    CHECK(text.find(kSecret) == std::string::npos);
}

TEST_CASE("sender: housekeeping ends overdue checks before any claim, whatever the connection's "
          "state, and a failure there does not stop the claims",
          "[outbound_sender][outbound_probe]") {
    {
        // The connection is paused and its circuit is irrelevant: the sweep is not a claim.
        Rig rig;
        rig.backend.queue.clear();
        rig.backend.conn->paused = true;
        rig.backend.overdue_ended = 3;
        CHECK(rig.tick() == 0);
        CHECK(rig.backend.overdue_calls == 1);
        CHECK(rig.backend.overdue_at_claim == 1); // asked before the first claim
        REQUIRE(rig.backend.last_fence.has_value());
        CHECK(rig.backend.last_fence->epoch == 77);
    }
    {
        // A connection that was removed is not looked at either.
        Rig rig;
        rig.backend.queue.clear();
        rig.backend.conn = std::unexpected(ConnectionError::NotFound);
        rig.tick();
        CHECK(rig.backend.overdue_calls == 1);
        CHECK(rig.backend.connection_reads == 0);
    }
    {
        // A failed sweep is a warning: the claims still run.
        Rig rig;
        rig.backend.overdue_error = Err::DbError;
        CHECK(rig.tick() == 1);
        CHECK(rig.backend.overdue_calls == 1);
        CHECK(rig.transport.sends == 1);
    }
    {
        // work() is the claiming half: it does not sweep.
        Rig rig;
        CHECK(rig.sender->work() == 1);
        CHECK(rig.backend.overdue_calls == 0);
    }
    {
        // Not the leader: nothing is asked.
        Rig rig;
        rig.fence = std::nullopt;
        rig.tick();
        CHECK(rig.backend.overdue_calls == 0);
    }
}

TEST_CASE("sender: no path sends the mutation again after an unclear send",
          "[outbound_sender][outbound_probe]") {
    // The mutation is sent once; its unclear answer opens the check; every later claim is a check
    // and sends a GET. The exact list of methods sent is POST and then only GET, whatever the
    // checks come to.
    const std::string k = key_of();
    for (const auto& answer :
         {definite(200, rows_of({})), definite(200, rows_of({element(k), element(k)})),
          definite(503, "{}"), definite(429, "{}"), definite(401, "{}"), cut_200(),
          not_sent_result(), lost_response()}) {
        Rig rig;
        std::vector<std::string> methods;
        rig.transport.script = [&](const PreparedRequest& request) -> SendResult {
            methods.push_back(request.method);
            if (request.method == "POST")
                return lost_response();
            return answer;
        };
        rig.backend.queue = {rig.pack_record("probe_api", "create_record")};
        rig.tick();
        REQUIRE(rig.backend.settles.size() == 1);
        CHECK(rig.backend.settles[0].probe == ProbeStep::Open);
        // The store hands the request out again as a check, and then again, as often as it likes.
        for (int i = 0; i < 3; ++i) {
            rig.backend.queue = {check_of(rig, "create_record", i)};
            rig.clock += 1h; // past any spacing
            rig.tick();
        }
        REQUIRE(methods.size() == 4);
        CHECK(methods[0] == "POST");
        CHECK(methods[1] == "GET");
        CHECK(methods[2] == "GET");
        CHECK(methods[3] == "GET");
        for (const auto& settle : rig.backend.settles) {
            CHECK(settle.to != S::Pending);
            CHECK(settle.to != S::RetryWait);
            CHECK(settle.to != S::Dead);
        }
        CHECK(rig.backend.releases.empty());
    }
}

TEST_CASE("sender: a check whose leadership is lost before the settle records only evidence",
          "[outbound_sender][outbound_probe]") {
    // Nothing changes the request's state: the late result is stored and the claim expires.
    Rig rig;
    rig.backend.queue = {check_of(rig)};
    rig.transport.result = definite(200, rows_of({}));
    rig.transport.script = [&](const PreparedRequest&) -> SendResult {
        rig.fence = std::nullopt; // leadership is lost during the send
        return definite(200, rows_of({}));
    };
    rig.tick();
    CHECK(rig.backend.settles.empty());
    REQUIRE(rig.backend.late.size() == 1);
    CHECK(rig.backend.late[0].second == "probe_found_none");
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

/// Settings with a CA bundle, two pins and a floor of 1.3.
TlsSettings trust_settings() {
    const auto ca = canonical_ca_bundle(kTlsTestRoot);
    REQUIRE(ca.has_value());
    TlsSettings settings;
    settings.ca_pem = *ca;
    settings.spki_pins = {std::string(43, 'A') + "=",
                          "jEi7U4li8aavfAlW4ksvcCxZ7lywns1Vmmm6oKtjtHo="};
    settings.min_version = TlsFloor::Tls13;
    return settings;
}

} // namespace

TEST_CASE("sender: the connection's TLS settings are on the mutation it sends",
          "[outbound_sender][outbound_tls]") {
    Rig rig;
    rig.backend.conn->spec.tls = trust_settings();
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->method == "POST");
    CHECK(rig.transport.seen->tls == std::optional<TlsSettings>{trust_settings()});
}

TEST_CASE(
    "sender: a connection with no TLS settings sends none, for a mutation, a read and a check",
    "[outbound_sender][outbound_tls]") {
    SECTION("a mutation") {
        Rig rig;
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK_FALSE(rig.transport.seen->tls.has_value());
    }
    SECTION("a read") {
        Rig rig;
        RequestRecord read = rig.record();
        read.definition_id = "ping";
        read.variables = *canonical_variable_bytes(*rig.catalogue.find("example_api", "ping"), {});
        rig.backend.queue = {read};
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK(rig.transport.seen->method == "GET");
        CHECK_FALSE(rig.transport.seen->tls.has_value());
    }
    SECTION("a check") {
        Rig rig;
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = definite(200, rows_of({element(key_of())}));
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK_FALSE(rig.transport.seen->tls.has_value());
    }
}

TEST_CASE("sender: the connection's TLS settings are on a read and on a check",
          "[outbound_sender][outbound_tls]") {
    SECTION("a read") {
        Rig rig;
        rig.backend.conn->spec.tls = trust_settings();
        RequestRecord read = rig.record();
        read.definition_id = "ping";
        read.variables = *canonical_variable_bytes(*rig.catalogue.find("example_api", "ping"), {});
        rig.backend.queue = {read};
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK(rig.transport.seen->method == "GET");
        CHECK(rig.transport.seen->tls == std::optional<TlsSettings>{trust_settings()});
    }
    SECTION("a check of a class C mutation") {
        Rig rig;
        rig.backend.conn->spec.tls = trust_settings();
        rig.backend.queue = {check_of(rig)};
        rig.transport.result = definite(200, rows_of({element(key_of())}));
        CHECK(rig.tick() == 1);
        REQUIRE(rig.transport.sends == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK(rig.transport.seen->method == "GET");
        CHECK(rig.transport.seen->tls == std::optional<TlsSettings>{trust_settings()});
    }
}

TEST_CASE("sender: a settings change between two sends reaches the second send",
          "[outbound_sender][outbound_tls]") {
    Rig rig;
    rig.backend.conn->spec.tls = trust_settings();
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->tls == std::optional<TlsSettings>{trust_settings()});
    rig.backend.conn->spec.tls->spki_pins.pop_back();
    rig.clock += 1h; // past any spacing
    rig.backend.queue = {rig.record()};
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.sends == 2);
    REQUIRE(rig.transport.seen->tls.has_value());
    CHECK(rig.transport.seen->tls->spki_pins.size() == 1);
    rig.backend.conn->spec.tls.reset();
    rig.clock += 1h;
    rig.backend.queue = {rig.record()};
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.sends == 3);
    CHECK_FALSE(rig.transport.seen->tls.has_value());
}

// --- the client key of a connection that names a client certificate -----------------------------

namespace {

using yuzu::test::ClientIdentityFixture;
using yuzu::test::CountingIdentitySource;

std::size_t held_rows(const Rig& rig) {
    return static_cast<std::size_t>(std::ranges::count_if(rig.rows, [](const SubmitAuditRow& row) {
        return row.action == "outbound.request.authorization_revoked" && row.result == "held";
    }));
}

/// Nothing a hold wrote, counted or logged shows the key or where it lives.
void check_key_not_shown(Rig& rig, const ClientIdentityFixture& ids) {
    std::string everything = rig.metrics.serialize();
    for (const auto& row : rig.rows)
        everything += row.action + row.result + row.detail + row.target_id;
    for (const auto& r : rig.backend.releases)
        everything += r.reason;
    for (const auto& secret : ids.secrets())
        CHECK(everything.find(secret) == std::string::npos);
}

} // namespace

TEST_CASE("sender client key: the key is read after the credential and before the intent, and the "
          "send carries it",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    source.on_load = [&rig] { rig.log.push_back("key"); };
    rig.backend.conn->spec.tls = ids.settings();
    CHECK(rig.tick() == 1);
    CHECK(source.loads() == 1);
    REQUIRE(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->client_identity != nullptr);
    CHECK(rig.transport.seen->tls == std::optional<TlsSettings>{ids.settings()});
    CHECK(rig.index("open_credential") < rig.index("key"));
    CHECK(rig.index("key") < rig.index("audit:outbound.request.send_intent"));
    CHECK(rig.index("audit:outbound.request.send_intent") < rig.index("send"));
    CHECK(source.asked() == std::vector<TlsSettings>{ids.settings()});
    check_key_not_shown(rig, ids);
}

TEST_CASE("sender client key: a connection that names no client certificate never reads a key",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1);
    CHECK(source.loads() == 0);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->client_identity == nullptr);
}

TEST_CASE("sender client key: a key that cannot be used holds the request with no intent and no "
          "attempt, and the same request sends once it can",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    struct Fault {
        const char* name;
        std::function<void(ClientIdentityFixture&)> make;
    };
    const std::vector<Fault> faults{
        {"the file is missing", [](ClientIdentityFixture& f) { f.remove_key(); }},
        {"the file is open to its group", [](ClientIdentityFixture& f) { f.loosen_key(); }},
    };
    for (const auto& fault : faults) {
        INFO(fault.name);
        ClientIdentityFixture ids;
        CountingIdentitySource source{ids.source()};
        Rig rig{0ms, 1, false, &source};
        rig.backend.conn->spec.tls = ids.settings();
        fault.make(ids);
        CHECK(rig.tick() == 1);
        CHECK(source.loads() == 1);
        CHECK(rig.transport.sends == 0);
        CHECK_FALSE(rig.logged("intent"));
        CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
        CHECK(rig.backend.settles.empty()); // no attempt row
        REQUIRE(rig.backend.releases.size() == 1);
        CHECK(rig.backend.releases[0].to == S::RetryWait);
        CHECK(rig.backend.releases[0].reason == "client_key_unavailable");
        CHECK(rig.counter(kRefused, "reason", "client_key_unavailable") == 1.0);
        CHECK(rig.counter(kRefused, "reason", "client_certificate_expired") == 0.0);
        CHECK(held_rows(rig) == 1);

        // The same fault again: the counter moves, the audit row is throttled as the others are.
        rig.backend.queue = {rig.record()};
        CHECK(rig.tick() == 1);
        CHECK(rig.counter(kRefused, "reason", "client_key_unavailable") == 2.0);
        CHECK(held_rows(rig) == 1);
        CHECK(rig.transport.sends == 0);
        check_key_not_shown(rig, ids);

        // Fixed: the same request is sent, with the identity.
        ids.write_key();
        rig.backend.queue = {rig.record()};
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 1);
        REQUIRE(rig.transport.seen.has_value());
        CHECK(rig.transport.seen->client_identity != nullptr);
        REQUIRE_FALSE(rig.backend.settles.empty());
        CHECK(rig.backend.settles.back().to == S::Delivered);
    }
}

TEST_CASE("sender client key: a stored chain that the write policy refuses holds the request, and a "
          "request of another connection is delivered",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    // The real file source judges the chain. The key file is sound; the chain is our certificate
    // twice, in canonical form, and the second is no authority that issued the first.
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    auto policy_broken = ids.settings();
    policy_broken.client_cert_pem += policy_broken.client_cert_pem;
    REQUIRE_FALSE(canonical_client_chain(policy_broken.client_cert_pem).has_value());
    REQUIRE_FALSE(validate_stored_tls(policy_broken).has_value());
    rig.backend.conn->spec.tls = policy_broken;
    Connection other = *rig.backend.conn;
    other.id = 8;
    other.spec.slug = "others";
    other.spec.tls = ids.settings();
    rig.backend.by_id[8] = other;

    CHECK(rig.tick() == 1);
    CHECK(source.loads() == 1);
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
    CHECK(rig.backend.settles.empty()); // no attempt row
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "client_key_unavailable");
    CHECK(rig.counter(kRefused, "reason", "client_key_unavailable") == 1.0);
    CHECK(rig.counter(kRefused, "reason", "connection_invalid") == 0.0);
    CHECK(held_rows(rig) == 1);
    check_key_not_shown(rig, ids);

    // A request of the other connection, whose chain the policy accepts, is delivered.
    auto delivered = rig.record();
    delivered.connection_id = 8;
    rig.backend.queue = {delivered};
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->client_identity != nullptr);
    REQUIRE_FALSE(rig.backend.settles.empty());
    CHECK(rig.backend.settles.back().to == S::Delivered);
}

TEST_CASE("sender client key: a stored spec broken in another way still ends the request, whatever "
          "its chain",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    auto policy_broken = ids.settings();
    policy_broken.client_cert_pem += policy_broken.client_cert_pem;
    rig.backend.conn->spec.tls = policy_broken;
    rig.backend.conn->spec.host = "10.0.0.1";
    CHECK(rig.tick() == 1);
    CHECK(source.loads() == 0);
    CHECK(rig.transport.sends == 0);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::Dead);
    CHECK(rig.counter(kRefused, "reason", "connection_invalid") == 1.0);
}

TEST_CASE("sender client key: an expired certificate holds under its own reason, and sends again "
          "once the clock is right",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    rig.backend.conn->spec.tls = ids.settings();
    ids.expire();
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
    CHECK(rig.backend.settles.empty());
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "client_certificate_expired");
    CHECK(rig.counter(kRefused, "reason", "client_certificate_expired") == 1.0);
    CHECK(rig.counter(kRefused, "reason", "client_key_unavailable") == 0.0);
    CHECK(held_rows(rig) == 1);
    check_key_not_shown(rig, ids);

    ids.unexpire();
    rig.backend.queue = {rig.record()};
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1);
}

TEST_CASE("sender client key: a fault the source reports maps to its own refusal",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    rig.backend.conn->spec.tls = ids.settings();
    source.fail_with(ClientIdentityFault::CertificateExpired);
    CHECK(rig.tick() == 1);
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases.back().reason == "client_certificate_expired");
    source.fail_with(ClientIdentityFault::KeyUnavailable);
    rig.backend.queue = {rig.record()};
    CHECK(rig.tick() == 1);
    REQUIRE(rig.backend.releases.size() == 2);
    CHECK(rig.backend.releases.back().reason == "client_key_unavailable");
    CHECK(rig.transport.sends == 0);
    CHECK(send_refusal_is_hold(SendRefusal::ClientKeyUnavailable));
    CHECK(send_refusal_is_hold(SendRefusal::ClientCertificateExpired));
    CHECK(send_refusal_name(SendRefusal::ClientKeyUnavailable) == "client_key_unavailable");
    CHECK(send_refusal_name(SendRefusal::ClientCertificateExpired) ==
          "client_certificate_expired");
}

TEST_CASE("sender client key: with no source a connection that names a certificate is held and "
          "nothing is sent",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    Rig rig; // no identity source
    rig.backend.conn->spec.tls = ids.settings();
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 0);
    CHECK_FALSE(rig.logged("audit:outbound.request.send_intent"));
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::RetryWait);
    CHECK(rig.backend.releases[0].reason == "client_key_unavailable");
    CHECK(rig.counter(kRefused, "reason", "client_key_unavailable") == 1.0);
}

TEST_CASE("sender client key: a request refused earlier never reads the key",
          "[outbound_sender][outbound_client_key]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    struct Row {
        const char* name;
        std::function<void(Rig&)> arrange;
    };
    const std::vector<Row> rows{
        {"the connection is paused", [](Rig& r) { r.backend.conn->paused = true; }},
        {"the definition is not allowed",
         [](Rig& r) { r.backend.conn->spec.allowed = {{"example_api", "ping"}}; }},
        {"the pack changed",
         [](Rig& r) { r.backend.queue[0].pack_digest_hex = std::string(64, '0'); }},
        {"the credential cannot be opened",
         [](Rig& r) { r.backend.credential_error = ConnectionError::CredentialUnavailable; }},
    };
    for (const auto& row : rows) {
        INFO(row.name);
        ClientIdentityFixture ids;
        CountingIdentitySource source{ids.source()};
        Rig rig{0ms, 1, false, &source};
        rig.backend.conn->spec.tls = ids.settings();
        row.arrange(rig);
        CHECK(rig.tick() == 1);
        CHECK(rig.transport.sends == 0);
        CHECK(source.loads() == 0);
    }
}

TEST_CASE("sender client key: the quota unit reserved before the key is read is given back",
          "[outbound_sender][outbound_client_key][quota]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    rig.backend.conn->spec.tls = ids.settings();
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    ids.remove_key();
    rig.tick();
    CHECK(rig.transport.sends == 0);
    // A unit left behind would make the next claim wait to learn the budget.
    ids.write_key();
    rig.backend.queue = {rig.pack_record("budget_api", "create_record")};
    rig.tick();
    CHECK(rig.transport.sends == 1);
    CHECK(rig.counter(kDeferred, "reason", "learning") == 0.0);
}

TEST_CASE("sender client key: a check carries the identity, and a fault holds it with its check "
          "open",
          "[outbound_sender][outbound_client_key][outbound_probe]") {
    YUZU_NEEDS_CLIENT_KEY_FILES();
    ClientIdentityFixture ids;
    CountingIdentitySource source{ids.source()};
    Rig rig{0ms, 1, false, &source};
    rig.backend.conn->spec.tls = ids.settings();
    rig.backend.queue = {check_of(rig)};
    rig.transport.result = definite(200, rows_of({element(key_of())}));
    CHECK(rig.tick() == 1);
    REQUIRE(rig.transport.sends == 1);
    REQUIRE(rig.transport.seen.has_value());
    CHECK(rig.transport.seen->method == "GET");
    CHECK(rig.transport.seen->client_identity != nullptr);
    CHECK(source.loads() == 1);

    ids.remove_key();
    rig.backend.queue = {check_of(rig)};
    rig.backend.releases.clear();
    CHECK(rig.tick() == 1);
    CHECK(rig.transport.sends == 1); // not sent again
    REQUIRE(rig.backend.releases.size() == 1);
    CHECK(rig.backend.releases[0].to == S::NeedsResolution);
    CHECK_FALSE(rig.backend.releases[0].probe_end);
    CHECK(rig.backend.releases[0].reason == "client_key_unavailable");
}
