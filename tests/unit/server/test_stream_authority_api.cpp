/**
 * test_stream_authority_api.cpp -- #7815: the StreamAuthorityApi seam and the ONE close helper
 * the three SSE execution surfaces share (`close_stream`).
 *
 * Pure cases drive `close_stream` with a capturing DataSink, a fake audit sink and a real
 * MetricsRegistry: the exact frame bytes (no `id:` line), the end of the body, the audit row
 * (written only for the server-initiated reasons, naming the ATTACH-TIME principal), the
 * counters, and the behaviour when the audit sink fails, throws or the peer is gone. The `[pg]`
 * cases run the production adapters against the shared real-gate rig: the recheck folds
 * `AuthRoutes::stream_authority` into a `StreamRecheck`, and the audit adapter stamps the
 * principal it is handed rather than re-resolving the request. No sleeps, no clock.
 */

#include "test_execution_owner_scope_rig.hpp"

#include "../../../server/core/src/stream_authority_api.hpp"

#include <yuzu/metrics.hpp>

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace sr = yuzu::server::stream_revalidate;
namespace det = yuzu::server::detail;
using yuzu::server::auth::CredentialCheck;
using namespace std::chrono_literals;

namespace {

using Reason = sr::StreamCloseReason;
using Cause = sr::StreamCloseCause;
using Decision = sr::StreamAuthorityWatch::Decision;
using Act = sr::StreamAuthorityWatch::Action;

Decision closing(Reason reason, Cause cause) {
    Decision d;
    d.action = Act::kClose;
    d.reason = reason;
    d.cause = cause;
    return d;
}

struct AuditRow {
    std::string action, result, principal_id, principal_role, principal_cls, target_type, target_id,
        detail;
};

// A capturing sink plus a fake audit sink, a real registry and a seam built over them.
struct Rig {
    std::string body;
    int done_calls = 0;
    bool write_ok = true;
    httplib::DataSink sink;

    std::vector<AuditRow> audit_rows;
    bool audit_returns = true;
    bool audit_throws = false;

    yuzu::MetricsRegistry metrics;
    sr::StreamAuthorityApi api;
    httplib::Request request;

    Rig() {
        sink.write = [this](const char* d, size_t n) {
            if (!write_ok)
                return false;
            body.append(d, n);
            return true;
        };
        sink.is_writable = [] { return true; };
        sink.done = [this] { ++done_calls; };
        api.audit_for_principal = [this](const httplib::Request&, const std::string& action,
                                         const std::string& result,
                                         const sr::StreamClosePrincipal& p,
                                         const std::string& target_type,
                                         const std::string& target_id, const std::string& detail) {
            if (audit_throws)
                throw std::runtime_error("audit store exploded");
            audit_rows.push_back(
                {action, result, p.id, p.role, p.cls, target_type, target_id, detail});
            return audit_returns;
        };
        api.recheck = [](const httplib::Request&, const std::string&,
                         const std::vector<sr::ScopeTarget>&) { return sr::StreamRecheck{}; };
        api.metrics = &metrics;
        // A pinned retry so the frame bytes are exact.
        api.retry_after_min = 2500ms;
        api.retry_after_jitter_max = 0ms;
    }

    sr::StreamCloseInfo info(det::SseSurface surface) {
        sr::StreamCloseInfo i;
        i.surface = surface;
        i.request = std::make_shared<const httplib::Request>(request);
        i.principal = {"mina", "admin", ""};
        i.correlation_id = "cid-1";
        if (surface != det::SseSurface::kLegacyEvents) {
            i.target_type = "Execution";
            i.target_id = "exec-9";
        }
        if (surface == det::SseSurface::kApiEvents)
            i.execution_id = "exec-9";
        return i;
    }

    double closes(const char* surface, const char* reason) {
        return metrics.counter(sr::kMetricStreamCloses, {{"surface", surface}, {"reason", reason}})
            .value();
    }
    double audit_failed(const char* surface) {
        return metrics.counter(sr::kMetricStreamCloseAuditFailed, {{"surface", surface}}).value();
    }
};

} // namespace

TEST_CASE("close frame: exact bytes, a retry line, no id line", "[stream][close][7815]") {
    Rig r;
    const auto frame = sr::build_close_frame(r.info(det::SseSurface::kApiEvents),
                                             Reason::kCredentialRevoked, 2500ms);
    // nlohmann orders object keys alphabetically.
    CHECK(frame == "event: stream-closed\n"
                   "retry: 2500\n"
                   "data: {\"correlation_id\":\"cid-1\",\"execution_id\":\"exec-9\","
                   "\"reason\":\"credential_revoked\",\"retry_after_ms\":2500,"
                   "\"type\":\"stream-closed\"}\n\n");
    // The client's Last-Event-ID must not advance past a frame the bus never numbered.
    CHECK(frame.rfind("id:", 0) == std::string::npos);
    CHECK(frame.find("\nid:") == std::string::npos);
}

TEST_CASE(
    "close frame: lifetime and auth_unavailable are stream-renew, the other two stream-closed",
    "[stream][close][7815]") {
    Rig r;
    const auto info = r.info(det::SseSurface::kApiEvents);

    // Exact bytes of the renewal: the event name and the body's `type` change, nothing else.
    const auto renew = sr::build_close_frame(info, Reason::kLifetimeExpired, 2500ms);
    CHECK(renew == "event: stream-renew\n"
                   "retry: 2500\n"
                   "data: {\"correlation_id\":\"cid-1\",\"execution_id\":\"exec-9\","
                   "\"reason\":\"lifetime_expired\",\"retry_after_ms\":2500,"
                   "\"type\":\"stream-renew\"}\n\n");
    CHECK(renew.rfind("id:", 0) == std::string::npos);
    CHECK(renew.find("\nid:") == std::string::npos);
    CHECK(std::string{sr::close_event_name(Reason::kLifetimeExpired)} == "stream-renew");

    // An unconfirmed authority is not a finding about the caller: it renews too.
    for (const auto surface : {det::SseSurface::kApiEvents, det::SseSurface::kDashboardExec,
                               det::SseSurface::kLegacyEvents}) {
        const auto frame = sr::build_close_frame(r.info(surface), Reason::kAuthUnavailable, 1000ms);
        CHECK(frame.rfind("event: stream-renew\nretry: 1000\ndata: ", 0) == 0);
        CHECK(frame.find("\"type\":\"stream-renew\"") != std::string::npos);
        CHECK(frame.find("\"reason\":\"auth_unavailable\"") != std::string::npos);
        CHECK(frame.find("stream-closed") == std::string::npos);
    }

    // The other two keep the event name `sse-close="stream-closed"` listens for, in the event line
    // and in the body, on every surface.
    for (const auto reason : {Reason::kCredentialRevoked, Reason::kAuthorityChanged}) {
        INFO(sr::close_reason_text(reason));
        CHECK(std::string{sr::close_event_name(reason)} == "stream-closed");
        for (const auto surface : {det::SseSurface::kApiEvents, det::SseSurface::kDashboardExec,
                                   det::SseSurface::kLegacyEvents}) {
            const auto frame = sr::build_close_frame(r.info(surface), reason, 1000ms);
            CHECK(frame.rfind("event: stream-closed\nretry: 1000\ndata: ", 0) == 0);
            CHECK(frame.find("\"type\":\"stream-closed\"") != std::string::npos);
            CHECK(frame.find("stream-renew") == std::string::npos);
        }
    }
}

TEST_CASE("close_stream: a lifetime close writes the renew frame, counts, never audits",
          "[stream][close][7815]") {
    Rig r;
    const auto info = r.info(det::SseSurface::kLegacyEvents);
    CHECK(sr::close_stream(r.sink, r.api, info, closing(Reason::kLifetimeExpired, Cause::kLifetime)));
    CHECK(r.body.rfind("event: stream-renew\n", 0) == 0);
    CHECK(r.body.find("stream-closed") == std::string::npos);
    CHECK(r.audit_rows.empty());
    CHECK(r.closes("legacy_events", "lifetime_expired") == 1.0);
    CHECK(r.done_calls == 1);
}

TEST_CASE("close frame: execution_id only where the surface names one, hostile text escaped",
          "[stream][close][7815]") {
    Rig r;
    auto legacy = r.info(det::SseSurface::kLegacyEvents);
    const auto plain = sr::build_close_frame(legacy, Reason::kAuthorityChanged, 1000ms);
    CHECK(plain.find("execution_id") == std::string::npos);
    CHECK(plain.find("\"reason\":\"authority_changed\"") != std::string::npos);

    legacy.correlation_id = "a\"b\nid: 99\n";
    const auto hostile = sr::build_close_frame(legacy, Reason::kAuthUnavailable, 1000ms);
    // One data line and the frame's two blank-line terminators only: the newline in the value is
    // escaped, so it cannot forge an `id:` field or end the frame early.
    CHECK(hostile.find("\nid:") == std::string::npos);
    CHECK(hostile.find("\n\n") == hostile.size() - 2);
}

TEST_CASE("close_stream: every reason writes one frame, ends the body and returns true",
          "[stream][close][7815]") {
    const std::pair<Reason, Cause> cases[] = {
        {Reason::kCredentialRevoked, Cause::kCredentialRevoked},
        {Reason::kAuthorityChanged, Cause::kScopeShrunk},
        {Reason::kAuthUnavailable, Cause::kDegradedGraceExpired},
        {Reason::kLifetimeExpired, Cause::kLifetime},
    };
    for (const auto& [reason, cause] : cases) {
        INFO(sr::close_reason_text(reason));
        Rig r;
        const auto info = r.info(det::SseSurface::kApiEvents);
        CHECK(sr::close_stream(r.sink, r.api, info, closing(reason, cause)));
        CHECK(r.body == sr::build_close_frame(info, reason, 2500ms));
        CHECK(r.done_calls == 1);
    }
}

TEST_CASE("close_stream: audit is written only for a server-initiated authority close, per surface",
          "[stream][close][7815]") {
    struct S {
        det::SseSurface surface;
        const char* label;
        const char* verb;
    };
    const S surfaces[] = {
        {det::SseSurface::kApiEvents, "api_events", "api.v1.events.close"},
        {det::SseSurface::kDashboardExec, "dashboard_exec", "execution.live_close"},
        {det::SseSurface::kLegacyEvents, "legacy_events", "events.stream.close"},
    };
    for (const auto& s : surfaces) {
        INFO(s.label);
        {
            Rig r;
            const auto info = r.info(s.surface);
            REQUIRE(sr::close_stream(r.sink, r.api, info,
                                     closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
            REQUIRE(r.audit_rows.size() == 1);
            const auto& row = r.audit_rows[0];
            CHECK(row.action == s.verb);
            CHECK(row.result == "success");
            // The attach-time actor, never re-derived from a request.
            CHECK(row.principal_id == "mina");
            CHECK(row.principal_role == "admin");
            CHECK(row.target_type == info.target_type);
            CHECK(row.target_id == info.target_id);
            CHECK(row.detail == "reason=credential_revoked cause=credential_revoked cid=cid-1 "
                                "role_as_of=attach");
        }
        {
            Rig r;
            REQUIRE(sr::close_stream(r.sink, r.api, r.info(s.surface),
                                     closing(Reason::kAuthorityChanged, Cause::kScopeGrew)));
            REQUIRE(r.audit_rows.size() == 1);
            CHECK(r.audit_rows[0].detail ==
                  "reason=authority_changed cause=scope_grew cid=cid-1 role_as_of=attach");
        }
        {
            Rig r;
            REQUIRE(sr::close_stream(r.sink, r.api, r.info(s.surface),
                                     closing(Reason::kAuthUnavailable, Cause::kDegradedGraceExpired)));
            REQUIRE(r.audit_rows.size() == 1);
            CHECK(r.audit_rows[0].detail ==
                  "reason=auth_unavailable cause=degraded_grace_expired cid=cid-1 role_as_of=attach");
        }
        {
            // The lifetime cap is counted, not audited.
            Rig r;
            REQUIRE(sr::close_stream(r.sink, r.api, r.info(s.surface),
                                     closing(Reason::kLifetimeExpired, Cause::kLifetime)));
            CHECK(r.audit_rows.empty());
            CHECK(r.closes(s.label, "lifetime_expired") == 1.0);
        }
    }
}

TEST_CASE("close_stream: the close counter moves by one for the surface and reason only",
          "[stream][close][7815]") {
    Rig r;
    REQUIRE(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kDashboardExec),
                             closing(Reason::kAuthorityChanged, Cause::kForbidden)));
    CHECK(r.closes("dashboard_exec", "authority_changed") == 1.0);
    for (const char* surface : {"api_events", "dashboard_exec", "legacy_events"}) {
        for (const char* reason : {"credential_revoked", "authority_changed", "auth_unavailable",
                                   "lifetime_expired", "client_disconnect"}) {
            if (std::string(surface) == "dashboard_exec" && std::string(reason) == "authority_changed")
                continue;
            INFO(surface << "/" << reason);
            CHECK(r.closes(surface, reason) == 0.0);
        }
        CHECK(r.audit_failed(surface) == 0.0);
    }
}

TEST_CASE("close_stream: a failing or throwing audit sink is counted and the stream still closes",
          "[stream][close][7815]") {
    for (const bool throws : {false, true}) {
        INFO("throws=" << throws);
        Rig r;
        r.audit_returns = false;
        r.audit_throws = throws;
        const auto info = r.info(det::SseSurface::kLegacyEvents);
        CHECK(sr::close_stream(r.sink, r.api, info,
                               closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
        CHECK(r.audit_failed("legacy_events") == 1.0);
        CHECK(r.closes("legacy_events", "credential_revoked") == 1.0);
        CHECK(r.body == sr::build_close_frame(info, Reason::kCredentialRevoked, 2500ms));
        CHECK(r.done_calls == 1);
    }
    // A lifetime close writes no row, so it can never count an audit failure.
    Rig r;
    r.audit_returns = false;
    CHECK(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kApiEvents),
                           closing(Reason::kLifetimeExpired, Cause::kLifetime)));
    CHECK(r.audit_failed("api_events") == 0.0);
}

TEST_CASE("close_stream: a wired audit sink with nothing to write to is counted, not skipped",
          "[stream][close][7815]") {
    // No request copy: the sink is wired but cannot be handed anything. Never a silent skip.
    {
        Rig r;
        auto info = r.info(det::SseSurface::kApiEvents);
        info.request = nullptr;
        CHECK(sr::close_stream(r.sink, r.api, info,
                               closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
        CHECK(r.audit_rows.empty());
        CHECK(r.audit_failed("api_events") == 1.0);
        CHECK(r.done_calls == 1); // the stream still closes
    }
    // A surface with no audit verb (not one of the three) is the same defect.
    {
        Rig r;
        CHECK(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kMcpGet),
                               closing(Reason::kAuthorityChanged, Cause::kForbidden)));
        CHECK(r.audit_rows.empty());
        CHECK(r.audit_failed("mcp_get") == 1.0);
    }
    // An audit-off seam (no sink at all) is not a failure.
    {
        Rig r;
        r.api.audit_for_principal = {};
        auto info = r.info(det::SseSurface::kApiEvents);
        info.request = nullptr;
        CHECK(sr::close_stream(r.sink, r.api, info,
                               closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
        CHECK(r.audit_failed("api_events") == 0.0);
    }
}

TEST_CASE("close_stream: a dead peer returns false, still audits and counts, never calls done()",
          "[stream][close][7815]") {
    Rig r;
    r.write_ok = false;
    CHECK_FALSE(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kApiEvents),
                                 closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
    CHECK(r.done_calls == 0);
    CHECK(r.body.empty());
    CHECK(r.audit_rows.size() == 1);
    CHECK(r.closes("api_events", "credential_revoked") == 1.0);
}

TEST_CASE("close_stream: a continue decision is refused and writes nothing", "[stream][close][7815]") {
    Rig r;
    CHECK_FALSE(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kApiEvents), Decision{}));
    CHECK(r.body.empty());
    CHECK(r.done_calls == 0);
    CHECK(r.audit_rows.empty());
    CHECK(r.closes("api_events", "auth_unavailable") == 0.0);
}

TEST_CASE("close_stream: no metrics registry and no audit sink are valid test seams",
          "[stream][close][7815]") {
    Rig r;
    r.api.metrics = nullptr;
    r.api.audit_for_principal = {};
    CHECK(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kApiEvents),
                           closing(Reason::kCredentialRevoked, Cause::kCredentialRevoked)));
    CHECK(r.done_calls == 1);
    CHECK_FALSE(r.body.empty());
    sr::note_client_disconnect(r.api, det::SseSurface::kApiEvents); // a no-op, must not crash
}

TEST_CASE("close_stream: retry_after_ms is drawn per stream from [1000, 5000] by default",
          "[stream][close][7815]") {
    sr::StreamAuthorityApi api; // defaults only
    CHECK(api.retry_after_min == 1000ms);
    CHECK(api.retry_after_jitter_max == 4000ms);
    Rig r;
    r.api.retry_after_min = api.retry_after_min;
    r.api.retry_after_jitter_max = api.retry_after_jitter_max;
    std::set<long long> seen;
    for (int i = 0; i < 200; ++i) {
        r.body.clear();
        REQUIRE(sr::close_stream(r.sink, r.api, r.info(det::SseSurface::kApiEvents),
                                 closing(Reason::kLifetimeExpired, Cause::kLifetime)));
        const auto at = r.body.find("retry: ");
        REQUIRE(at != std::string::npos);
        const long long ms = std::stoll(r.body.substr(at + 7));
        CHECK(ms >= 1000);
        CHECK(ms <= 5000);
        // The data line carries the same number the retry line does.
        CHECK(r.body.find("\"retry_after_ms\":" + std::to_string(ms) + ",") != std::string::npos);
        seen.insert(ms);
    }
    CHECK(seen.size() > 1); // jittered, not a constant
}

TEST_CASE("note_client_disconnect counts a departed client, never audits", "[stream][close][7815]") {
    Rig r;
    sr::note_client_disconnect(r.api, det::SseSurface::kLegacyEvents);
    sr::note_client_disconnect(r.api, det::SseSurface::kLegacyEvents);
    CHECK(r.closes("legacy_events", "client_disconnect") == 2.0);
    CHECK(r.audit_rows.empty());
}

TEST_CASE("the audit verbs and the reason policy are the ruled ones", "[stream][close][7815]") {
    CHECK(std::string(sr::close_audit_action(det::SseSurface::kApiEvents)) == "api.v1.events.close");
    CHECK(std::string(sr::close_audit_action(det::SseSurface::kDashboardExec)) ==
          "execution.live_close");
    CHECK(std::string(sr::close_audit_action(det::SseSurface::kLegacyEvents)) ==
          "events.stream.close");
    CHECK(std::string(sr::close_audit_action(det::SseSurface::kMcpGet)).empty());
    CHECK(sr::close_reason_is_audited(Reason::kCredentialRevoked));
    CHECK(sr::close_reason_is_audited(Reason::kAuthorityChanged));
    CHECK(sr::close_reason_is_audited(Reason::kAuthUnavailable));
    CHECK_FALSE(sr::close_reason_is_audited(Reason::kLifetimeExpired));
}

TEST_CASE("the close counters are described and seeded at zero for every surface and reason",
          "[stream][close][7815]") {
    yuzu::MetricsRegistry metrics;
    sr::describe_and_seed_stream_close_metrics(metrics);
    const auto text = metrics.serialize();
    CHECK(text.find("# TYPE yuzu_server_sse_stream_closes_total counter") != std::string::npos);
    CHECK(text.find("# TYPE yuzu_server_sse_stream_close_audit_failed_total counter") !=
          std::string::npos);
    CHECK(text.find("# TYPE yuzu_server_sse_stream_frames_dropped_total counter") !=
          std::string::npos);
    // The close count precedes the frame write, so the HELP must not claim delivery.
    CHECK(text.find("counted before the final frame") != std::string::npos);
    CHECK(text.find("wrote a final frame") == std::string::npos);
    for (const char* surface : {"api_events", "dashboard_exec", "legacy_events"}) {
        const auto series = std::string("yuzu_server_sse_stream_frames_dropped_total{surface=\"") +
                            surface + "\"} 0";
        CHECK(text.find(series) != std::string::npos);
    }
    std::size_t close_series = 0;
    std::size_t failed_series = 0;
    std::size_t at = 0;
    while ((at = text.find('\n', at)) != std::string::npos) {
        ++at;
        const auto eol = text.find('\n', at);
        const auto line = text.substr(at, eol == std::string::npos ? std::string::npos : eol - at);
        if (line.rfind("yuzu_server_sse_stream_closes_total{", 0) == 0) {
            ++close_series;
            CHECK(line.substr(line.size() - 2) == " 0");
        } else if (line.rfind("yuzu_server_sse_stream_close_audit_failed_total{", 0) == 0) {
            ++failed_series;
            CHECK(line.substr(line.size() - 2) == " 0");
        }
    }
    CHECK(close_series == 3 * 5); // three surfaces x four wire reasons + client_disconnect
    CHECK(failed_series == 3);
    for (const char* surface : {"api_events", "dashboard_exec", "legacy_events"}) {
        for (const char* reason : {"credential_revoked", "authority_changed", "auth_unavailable",
                                   "lifetime_expired", "client_disconnect"}) {
            CHECK(text.find(std::string("surface=\"") + surface + "\"") != std::string::npos);
            CHECK(text.find(std::string("reason=\"") + reason + "\"") != std::string::npos);
        }
    }
}

TEST_CASE("make_stream_authority_api refuses a missing recheck and carries the injected knobs",
          "[stream][close][7815]") {
    CHECK(sr::make_stream_authority_api({}, {}, nullptr) == nullptr);
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick = 0ms;
    cfg.tick_jitter_max = 0ms;
    const auto at = std::chrono::steady_clock::time_point{} + 7h;
    auto api = sr::make_stream_authority_api(
        [](const httplib::Request&, const std::string&, const std::vector<sr::ScopeTarget>&) {
            return sr::StreamRecheck{CredentialCheck::kValid, {}};
        },
        {}, nullptr, [at] { return at; }, cfg);
    REQUIRE(api != nullptr);
    CHECK(api->clock() == at);
    CHECK(api->watch.tick == 0ms);
    CHECK(api->watch.grace == sr::kStreamRecheckGrace);   // untouched fields keep the constants
    CHECK(api->watch.lifetime == sr::kStreamMaxLifetime);
}

// A provider must say what stops a recheck between targets, and the close facts must own the
// request they name. Both are compile-time facts.
template <class Api>
concept watch_without_closing = requires(Api api, std::shared_ptr<const httplib::Request> req) {
    sr::make_stream_watch(api, req, std::string{}, std::vector<sr::ScopeTarget>{},
                          std::vector<sr::ScopeSet>{});
};
static_assert(!watch_without_closing<std::shared_ptr<const sr::StreamAuthorityApi>>);
static_assert(std::is_same_v<decltype(sr::StreamCloseInfo::request),
                             std::shared_ptr<const httplib::Request>>);

TEST_CASE("make_stream_watch rechecks with the stream's own request and the attach principal",
          "[stream][close][7815]") {
    int calls = 0;
    std::string seen_principal, seen_header;
    std::vector<sr::ScopeTarget> seen_targets;
    sr::StreamAuthorityWatch::Config cfg;
    cfg.tick = 0ms;
    cfg.tick_jitter_max = 0ms;
    auto api = sr::make_stream_authority_api(
        [&](const httplib::Request& req, const std::string& principal,
            const std::vector<sr::ScopeTarget>& targets) {
            ++calls;
            seen_principal = principal;
            seen_header = req.get_header_value("Authorization");
            seen_targets = targets;
            return sr::StreamRecheck{CredentialCheck::kRevoked, {}};
        },
        {}, nullptr, {}, cfg);
    REQUIRE(api);
    auto req = std::make_shared<httplib::Request>();
    req->set_header("Authorization", "Bearer t");
    auto watch =
        sr::make_stream_watch(api, req, "mina", {{"Execution", "Read"}}, {sr::ScopeSet{}}, {});
    const auto d = watch.on_pass();
    CHECK(calls == 1);
    CHECK(seen_principal == "mina");
    CHECK(seen_header == "Bearer t");
    REQUIRE(seen_targets.size() == 1);
    CHECK(seen_targets[0].securable == "Execution");
    CHECK(seen_targets[0].operation == "Read");
    CHECK(d.action == Act::kClose);
    CHECK(d.reason == Reason::kCredentialRevoked);
}

// ── production adapters, on the real-gate rig ────────────────────────────────

namespace {
using yuzu::test::ExecutionOwnerRig;

httplib::Request request_with(const ExecutionOwnerRig::Headers& headers) {
    httplib::Request req;
    for (const auto& [k, v] : headers)
        req.set_header(k, v);
    return req;
}
} // namespace

TEST_CASE("recheck_via_auth_routes folds one stream_authority call per target",
          "[pg][stream][close][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto recheck = sr::recheck_via_auth_routes(*r.auth);
    const std::vector<sr::ScopeTarget> two{{"Execution", "Read"}, {"Response", "Read"}};

    // A global Execution:Read operator (no Response:Read grant): valid; the first target is
    // admitted unfiltered, the second is a definitive deny. Answers stay in target order.
    {
        const auto answer = recheck(request_with(ExecutionOwnerRig::bearer(r.creds.mina)), "mina", two);
        CHECK(answer.credential == CredentialCheck::kValid);
        REQUIRE(answer.scopes.size() == 2);
        CHECK(answer.scopes[0].answer == sr::ScopeAnswer::kAdmitted);
        CHECK_FALSE(answer.scopes[0].scope.has_value()); // nullopt: unfiltered
        CHECK(answer.scopes[1].answer == sr::ScopeAnswer::kForbidden);
    }
    // A service-scoped token: admitted with an engaged (here empty) filter.
    {
        const auto answer = recheck(request_with(ExecutionOwnerRig::bearer(r.creds.svc_none)), "mina",
                                    {{"Execution", "Read"}});
        CHECK(answer.credential == CredentialCheck::kValid);
        REQUIRE(answer.scopes.size() == 1);
        CHECK(answer.scopes[0].answer == sr::ScopeAnswer::kAdmitted);
        REQUIRE(answer.scopes[0].scope.has_value());
        CHECK(answer.scopes[0].scope->empty());
    }
    // A revoked token: kRevoked, one entry per target, none of them an admit.
    {
        const auto token = r.mint("mina");
        r.revoke_token(token);
        const auto answer = recheck(request_with(ExecutionOwnerRig::bearer(token)), "mina", two);
        CHECK(answer.credential == CredentialCheck::kRevoked);
        REQUIRE(answer.scopes.size() == 2);
        for (const auto& s : answer.scopes)
            CHECK(s.answer != sr::ScopeAnswer::kAdmitted);
    }
    // The same credential for a different expected principal is not valid.
    CHECK(recheck(request_with(ExecutionOwnerRig::bearer(r.creds.mina)), "someone-else", two)
              .credential == CredentialCheck::kRevoked);
    // No targets is never an admit.
    CHECK(recheck(request_with(ExecutionOwnerRig::bearer(r.creds.mina)), "mina", {}).credential ==
          CredentialCheck::kIndeterminate);
}

TEST_CASE("principal_audit_via_auth_routes stamps the attach-time principal, not the request's",
          "[pg][stream][close][7815]") {
    YUZU_REQUIRE_PG_DB_TPL(db, yuzu::test::response_execution_authz_tpl);
    ExecutionOwnerRig r{db.dsn()};
    const auto audit = sr::principal_audit_via_auth_routes(*r.auth);
    // The attach request's credential is gone by the time the row is written: this request
    // resolves to nobody, and the row must still name the principal captured at attach.
    const auto req = request_with(ExecutionOwnerRig::bearer("yuzu_revoked_or_unknown"));
    REQUIRE(audit(req, "api.v1.events.close", "success", {"mina", "admin", ""}, "Execution",
                  "exec-9", "reason=credential_revoked cause=credential_revoked cid=c1 "
                            "role_as_of=attach"));
    yuzu::server::AuditQuery q;
    q.action = "api.v1.events.close";
    q.limit = 100;
    const auto rows = r.audit_store.query(q);
    REQUIRE(rows.has_value());
    REQUIRE(rows->size() == 1);
    const auto& row = (*rows)[0];
    CHECK(row.principal == "mina");
    CHECK(row.principal_role == "admin");
    CHECK(row.result == "success");
    CHECK(row.target_type == "Execution");
    CHECK(row.target_id == "exec-9");
    CHECK(row.detail.find("reason=credential_revoked") != std::string::npos);
}
