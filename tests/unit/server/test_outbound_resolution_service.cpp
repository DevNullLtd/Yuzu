/**
 * test_outbound_resolution_service.cpp -- the operator resolution service
 * (outbound_resolution_service.hpp): cancel, resolve, replay of a `dead` request and preview, over
 * a fake backend and a fake audit sink. No Postgres. The store's own guards are tested in
 * test_outbound_request_store_resolution.cpp.
 */
#include "outbound_resolution_service.hpp"

#include "outbound_pack.hpp"
#include "outbound_render.hpp"
#include "outbound_request_support.hpp"

#include <catch2/catch_test_macros.hpp>
#include <yuzu/metrics.hpp>

#include <chrono>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace yuzu::server::outbound;
using yuzu::test::request_catalogue;
using yuzu::test::request_connection;
using Err = ResolutionError;
using S = RequestState;

namespace {

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";

/// The scope of the submitter of the fake request (see FakeBackend::owner).
const RequestReadScope kOwnScope = RequestReadScope::own("alice");

/// A one-request backend that behaves as the store's guarded statements do, and records the order
/// of its calls together with the audit rows (`events`).
struct FakeBackend final : ResolutionBackend {
    bool is_open = true;
    RequestHead head;
    std::optional<RequestError> head_error;
    std::optional<RequestError> change_error;
    /// Called once right after the first `head_of`: lets a test move the request on between the
    /// service's read and its change.
    std::function<void(FakeBackend&)> after_first_read;
    bool first_read_done = false;
    /// Called right after the flag is cleared: lets a test move the request on between the owed
    /// row and the change.
    std::function<void(FakeBackend&)> after_mark;
    /// Called right after a change that matched nothing: lets a test move the request on between
    /// that change and the service's fresh read.
    std::function<void(FakeBackend&)> after_miss;
    /// Called when the service reads the whole request for the owed row, before the answer is
    /// built.
    std::function<void(FakeBackend&)> before_record;
    std::vector<std::string>* events = nullptr;
    int changes = 0;
    mutable int head_reads = 0; ///< every head_of call, answered or not
    std::int32_t last_attempt = -1;
    std::string last_ref;
    std::chrono::seconds last_ttl{0};
    std::optional<RequestError> mark_error;
    std::vector<std::pair<std::string, std::int32_t>> marked;
    std::vector<std::string> marked_reasons; ///< the reason each mark named
    bool mark_keeps_flag = false;            ///< the mark answers false and leaves the flag set
    /// The state and attempt every cancel was made from, in order.
    std::vector<std::pair<S, std::int32_t>> cancels;
    /// Called at the start of every cancel with its number (1 for the first): lets a test move the
    /// request on between the service's read and the guarded change.
    std::function<void(FakeBackend&, int)> before_cancel;
    /// The request carries an ordering key (the store's cancel then also accepts a dead request).
    bool keyed = false;
    // --- replay and preview
    bool dropped = false; ///< the payload was dropped
    std::optional<RequestError> dropped_error;
    std::vector<AttemptEvidence> attempts; ///< what attempts_for answers
    std::optional<RequestError> attempts_error;
    std::optional<RequestError> variables_error; ///< the read with variables fails
    bool queue_full = false;                     ///< replay_dead answers QueueFull
    std::optional<Connection> conn = request_connection(7);
    std::optional<ConnectionError> conn_error; ///< connection_of fails with this instead
    DefinitionCatalogue cat = request_catalogue();
    std::int32_t replay_attempt = -1;
    std::chrono::seconds replay_ttl{0};
    /// Called once right after the first `record_with_variables_of`: lets a test move the request
    /// on between the service's checks and its change.
    std::function<void(FakeBackend&)> after_first_variables_read;
    bool first_variables_done = false;
    bool strip_variables = false; ///< the record comes back with no variables (payload gone)
    std::string owner = "alice";  ///< the submitter of the request
    /// The submitter of the scope of every `record_with_variables_of`, in order (nullopt: all).
    mutable std::vector<std::optional<std::string>> variables_scopes;
    /// The submitter of the scope of every `head_of`, in order (nullopt: all).
    mutable std::vector<std::optional<std::string>> head_scopes;

    FakeBackend() {
        head.state = S::NeedsResolution;
        head.attempt_no = 2;
        head.generation = 1;
        head.outcome_reason = std::string{reason::kClaimLostAfterIntent};
    }
    void log(const std::string& what) const {
        if (events)
            events->push_back(what);
    }
    bool open() const override { return is_open; }
    Result<RequestHead> head_of(std::string_view, const RequestReadScope& scope) const override {
        ++head_reads;
        head_scopes.push_back(scope.submitter());
        // As the store: a request of another submitter is not read, and answers as an unknown id.
        if (scope.submitter() && *scope.submitter() != owner)
            return std::unexpected(RequestError::NotFound);
        if (head_error)
            return std::unexpected(*head_error);
        auto answer = head;
        auto* self = const_cast<FakeBackend*>(this);
        if (!first_read_done) {
            self->first_read_done = true;
            if (after_first_read)
                after_first_read(*self);
        }
        return answer;
    }
    RequestRecord make_record(std::string_view id) const {
        RequestRecord r;
        r.id = std::string{id};
        r.connection_id = 7;
        r.pack = "example_api";
        r.definition_id = "create_record";
        r.state = head.state;
        r.attempt_no = head.attempt_no;
        r.generation = head.generation;
        r.outcome_reason = head.outcome_reason;
        r.audit_owed = head.audit_owed;
        if (head.check_open)
            r.probe_deadline_ms = 4'102'444'800'000;
        r.duplicate_found = head.duplicate_found;
        return r;
    }
    Result<RequestRecord> record_of(std::string_view id) const override {
        log("read:record");
        if (before_record)
            before_record(*const_cast<FakeBackend*>(this));
        return make_record(id);
    }
    /// The record a preview renders: a shipped definition with its variables.
    RequestRecord full_record(std::string_view id) const {
        auto r = make_record(id);
        const auto* def = cat.find("example_api", "create_record");
        const auto* pack = cat.find_pack("example_api");
        r.pack_version = 1;
        r.pack_digest_hex = to_hex(pack->digest());
        r.submitter = owner;
        r.expires_at_ms = 4'102'444'800'000;
        r.variables = *canonical_variable_bytes(*def, {{"title", "TITLE-VALUE"}});
        return r;
    }
    Result<RequestRecord> record_with_variables_of(std::string_view id,
                                                   const RequestReadScope& scope) const override {
        log("read:variables");
        variables_scopes.push_back(scope.submitter());
        // As the store: a request of another submitter is not read, and answers as an unknown id.
        if (scope.submitter() && *scope.submitter() != owner)
            return std::unexpected(RequestError::NotFound);
        if (variables_error)
            return std::unexpected(*variables_error);
        auto answer = full_record(id);
        if (strip_variables)
            answer.variables.reset();
        auto* self = const_cast<FakeBackend*>(this);
        if (!first_variables_done) {
            self->first_variables_done = true;
            if (after_first_variables_read)
                after_first_variables_read(*self);
        }
        return answer;
    }
    Result<bool> payload_dropped(std::string_view) const override {
        log("read:dropped");
        if (dropped_error)
            return std::unexpected(*dropped_error);
        return dropped;
    }
    Result<std::vector<AttemptEvidence>> attempts_for(std::string_view) const override {
        log("read:attempts");
        if (attempts_error)
            return std::unexpected(*attempts_error);
        return attempts;
    }
    ConnectionResult connection_of(std::int64_t) const override {
        log("read:connection");
        if (conn_error)
            return std::unexpected(*conn_error);
        if (!conn)
            return std::unexpected(ConnectionError::NotFound);
        return *conn;
    }
    const DefinitionCatalogue& catalogue() const override { return cat; }
    Result<TransitionOutcome> replay_dead(std::string_view, std::int32_t attempt,
                                          std::chrono::seconds ttl) override {
        replay_attempt = attempt;
        replay_ttl = ttl;
        if (queue_full) {
            log("change:replay");
            return std::unexpected(RequestError::QueueFull);
        }
        // As the store's guarded change: a `dead` request at the attempt, whose payload is held,
        // that does not owe the sender's row and on which no check found more than one row.
        return finish("replay",
                      !head.audit_owed && head.state == S::Dead && head.attempt_no == attempt &&
                          !dropped && !head.duplicate_found,
                      S::Pending, reason::kOperatorReplayed, true);
    }
    Result<bool> mark_audit_written(std::string_view id, std::int32_t attempt,
                                    std::string_view outcome_reason) override {
        log("mark");
        if (mark_error)
            return std::unexpected(*mark_error);
        marked.emplace_back(std::string{id}, attempt);
        marked_reasons.emplace_back(outcome_reason);
        if (mark_keeps_flag)
            return false;
        head.audit_owed = false;
        if (after_mark)
            after_mark(*this);
        return true;
    }
    Result<TransitionOutcome> finish(const char* what, bool allowed, S to,
                                     std::string_view why, bool bump) {
        log(std::string{"change:"} + what);
        if (change_error)
            return std::unexpected(*change_error);
        ++changes;
        if (!allowed) {
            if (after_miss)
                after_miss(*this);
            return TransitionOutcome{};
        }
        head.state = to;
        head.outcome_reason = std::string{why};
        if (bump)
            ++head.generation;
        return TransitionOutcome{true, head.state, head.generation};
    }
    /// As the store's guarded statements of the three resolve kinds: the state, the attempt
    /// number the caller saw, and a request that owes the sender's row is not matched.
    bool resolvable(std::int32_t attempt) const {
        return !head.audit_owed && head.state == S::NeedsResolution && head.attempt_no == attempt;
    }
    /// The guarded cancel, as the store's: only a request still in `from` with attempt `attempt`,
    /// and not one that still owes the sender's row, in any state.
    Result<TransitionOutcome> cancel(std::string_view, S from, std::int32_t attempt) override {
        cancels.emplace_back(from, attempt);
        if (before_cancel)
            before_cancel(*this, static_cast<int>(cancels.size()));
        return finish("cancel",
                      !head.audit_owed &&
                          (head.state == S::Pending || head.state == S::RetryWait ||
                           (head.state == S::Dead && keyed)) &&
                          head.state == from && head.attempt_no == attempt,
                      S::Cancelled, reason::kOperatorCancelled, false);
    }
    Result<TransitionOutcome> resolve_delivered(std::string_view, std::int32_t attempt,
                                                std::string_view ref) override {
        last_attempt = attempt;
        last_ref = std::string{ref};
        return finish("delivered", resolvable(attempt), S::Delivered, reason::kOperatorDelivered,
                      false);
    }
    Result<TransitionOutcome> resolve_send_again(std::string_view, std::int32_t attempt,
                                                 std::chrono::seconds ttl) override {
        last_attempt = attempt;
        last_ttl = ttl;
        // As the store's guard: a request whose check is open, or found more than one row, is not
        // sent again.
        return finish("send_again",
                      resolvable(attempt) && !head.check_open && !head.duplicate_found, S::Pending,
                      reason::kOperatorResend, true);
    }
    Result<TransitionOutcome> resolve_abandon(std::string_view, std::int32_t attempt) override {
        last_attempt = attempt;
        return finish("abandon", resolvable(attempt), S::Abandoned, reason::kOperatorAbandoned,
                      false);
    }
};

struct Harness {
    FakeBackend backend;
    std::vector<std::string> events;
    std::vector<SubmitAuditRow> rows;
    bool audit_down = false;
    bool fail_from_second = false; ///< the first row is stored, the later ones are not
    bool audit_throws = false;
    bool outcome_rows_refused = false; ///< the sender's outcome row (not the operator's) fails
    yuzu::MetricsRegistry metrics;
    ResolutionService service;
    Actor actor;

    Harness()
        : service(backend, [this](const SubmitAuditRow& row) {
              events.push_back("audit:" + row.result);
              if (outcome_rows_refused && row.action == "outbound.request.outcome")
                  return false;
              if (audit_throws)
                  throw std::runtime_error("sink down");
              if (audit_down || (fail_from_second && !rows.empty()))
                  return false;
              rows.push_back(row);
              return true;
          }) {
        backend.events = &events;
        service.set_metrics(&metrics);
        actor.principal = "operator-1";
        actor.correlation_id = "corr-1";
    }

    ResolveCommand command(ResolveAction action) const {
        ResolveCommand c;
        c.id = kId;
        c.action = action;
        c.expected_attempt_no = 2;
        c.confirm_duplicate_risk = action == ResolveAction::SendAgain;
        return c;
    }
    /// The request as a `dead` one the vendor refused in its second, settled attempt.
    void make_dead() {
        backend.head.state = S::Dead;
        backend.head.attempt_no = 2;
        backend.head.outcome_reason = std::string{reason::kRejectedByVendor};
        backend.attempts = {settled(1, "retry"), settled(2, "rejected")};
    }
    static AttemptEvidence settled(std::int32_t no, std::string result) {
        AttemptEvidence a;
        a.attempt_no = no;
        a.send_intent_at_ms = 1000 * no;
        a.result = std::move(result);
        a.settled_at_ms = 1000 * no + 1;
        return a;
    }
    /// The preview token of the request as the fake backend holds it now, for generation +
    /// `generation_offset` (the next generation is the one a replay must carry).
    std::string token(std::int32_t generation_offset = 1) const {
        const auto record = backend.full_record(kId);
        return preview_token(record, *backend.conn, record.generation + generation_offset);
    }
    ReplayCommand replay_command() const {
        ReplayCommand c;
        c.id = kId;
        c.expected_attempt_no = 2;
        c.preview_token = token();
        return c;
    }
    std::string counter(const char* action, const char* result) {
        return std::to_string(static_cast<long long>(
            metrics
                .counter(std::string{kOperatorActionsMetric},
                         {{"action", action}, {"result", result}})
                .value()));
    }
};

Err error_of(const ResolutionService::Result<ResolutionResult>& r) {
    return r ? Err::kCount : r.error().error;
}
Err error_of_preview(const ResolutionService::Result<ReplayPreview>& r) {
    return r ? Err::kCount : r.error().error;
}

} // namespace

TEST_CASE("resolution service: the attempted audit row comes before the change, the outcome row "
          "after",
          "[outbound_resolution]") {
    Harness h;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Abandon));
    REQUIRE(r.has_value());
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:abandon",
                                               "audit:success"});
    CHECK(r->state == S::Abandoned);
    CHECK_FALSE(r->repeat);
    CHECK(r->audit_persisted);
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].action == kResolveAuditAction);
    CHECK(h.rows[0].result == "attempted");
    CHECK(h.rows[1].result == "success");
    CHECK(h.rows[1].target_id == kId);
    CHECK(h.counter("abandon", "applied") == "1");
}

TEST_CASE("resolution service: cancel writes its own audit action", "[outbound_resolution]") {
    Harness h;
    h.backend.head.state = S::RetryWait;
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].action == kCancelAuditAction);
    CHECK(h.events.front() == "audit:attempted");
    CHECK(h.counter("cancel", "applied") == "1");
}

TEST_CASE("resolution service: cancel releases a dead request that has an ordering key",
          "[outbound_resolution][outbound_ordering]") {
    Harness h;
    h.backend.head.state = S::Dead;
    h.backend.head.outcome_reason = std::string{reason::kRejectedByVendor};
    h.backend.keyed = true;
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    CHECK_FALSE(r->repeat);
    CHECK(h.events ==
          std::vector<std::string>{"audit:attempted", "change:cancel", "audit:success"});
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].action == kCancelAuditAction);
    CHECK(h.rows[0].detail.find("from=dead") != std::string::npos);
    CHECK(h.rows[1].detail.find("state=cancelled") != std::string::npos);
    CHECK(h.counter("cancel", "applied") == "1");

    // The same call again is a repeat: nothing is changed and no row is written.
    const auto again = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(again.has_value());
    CHECK(again->repeat);
    CHECK(h.backend.changes == 1);
    CHECK(h.rows.size() == 2);
}

TEST_CASE("resolution service: cancel of a dead request with no ordering key is wrong_state",
          "[outbound_resolution][outbound_ordering]") {
    Harness h;
    h.backend.head.state = S::Dead;
    h.backend.head.outcome_reason = std::string{reason::kRejectedByVendor};
    h.backend.keyed = false;
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    // The read of a `dead` request does not show whether it has an ordering key, so the fresh read
    // after the first miss (the same state, attempt and generation) still reads as a request a
    // cancel may take, and the change is made once more, from the same state and attempt. The
    // store refuses it again and nothing is changed.
    REQUIRE(h.backend.cancels.size() == 2);
    CHECK(h.backend.cancels[0] == std::make_pair(S::Dead, std::int32_t{2}));
    CHECK(h.backend.cancels[1] == h.backend.cancels[0]);
    CHECK(h.backend.changes == 2);
    CHECK(h.backend.head.attempt_no == 2);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    CHECK(h.backend.head.state == S::Dead);
    CHECK(h.rows.back().result == "denied");
    CHECK(h.counter("cancel", "refused") == "1");
    // The refusal name stays the one every other wrong state has.
    CHECK(resolution_error_name(Err::WrongState) == "wrong_state");
}

TEST_CASE("resolution service: an audit store that is down changes nothing",
          "[outbound_resolution]") {
    Harness h;
    h.audit_down = true;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::SendAgain));
    CHECK(error_of(r) == Err::Unavailable);
    CHECK(h.backend.changes == 0);
    CHECK(h.backend.head.state == S::NeedsResolution);
    CHECK(retry_after_seconds(Err::Unavailable) == kStoreUnavailableRetrySeconds);
    CHECK(h.counter("send_again", "failed") == "1");

    Harness t;
    t.audit_throws = true;
    CHECK(error_of(t.service.cancel(t.actor, kId, std::nullopt)) == Err::Unavailable);
    CHECK(t.backend.changes == 0);
}

TEST_CASE("resolution service: an outcome row that cannot be stored is counted and the change "
          "stands",
          "[outbound_resolution]") {
    Harness h;
    h.fail_from_second = true;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Delivered));
    REQUIRE(r.has_value());
    CHECK(r->state == S::Delivered);
    CHECK_FALSE(r->audit_persisted);
    CHECK(h.backend.changes == 1);
    CHECK(h.metrics
              .counter(std::string{kResolutionAuditFailuresMetric},
                       {{"action", std::string{kResolveAuditAction}}})
              .value() == 1.0);
    CHECK(h.counter("delivered", "applied") == "1");
}

TEST_CASE("resolution service: a repeat of an applied action is a success that changes and "
          "audits nothing",
          "[outbound_resolution]") {
    Harness h;
    REQUIRE(h.service.resolve(h.actor, h.command(ResolveAction::Delivered)).has_value());
    const auto rows_before = h.rows.size();
    const auto changes_before = h.backend.changes;
    const auto again = h.service.resolve(h.actor, h.command(ResolveAction::Delivered));
    REQUIRE(again.has_value());
    CHECK(again->repeat);
    CHECK(again->state == S::Delivered);
    CHECK(h.rows.size() == rows_before);
    CHECK(h.backend.changes == changes_before);
    CHECK(h.counter("delivered", "repeat") == "1");

    Harness c;
    c.backend.head.state = S::Pending;
    REQUIRE(c.service.cancel(c.actor, kId, std::nullopt).has_value());
    const auto cancel_again = c.service.cancel(c.actor, kId, std::nullopt);
    REQUIRE(cancel_again.has_value());
    CHECK(cancel_again->repeat);
    CHECK(c.backend.changes == 1);

    Harness s;
    const auto first = s.service.resolve(s.actor, s.command(ResolveAction::SendAgain));
    REQUIRE(first.has_value());
    CHECK(first->generation == 2);
    const auto second = s.service.resolve(s.actor, s.command(ResolveAction::SendAgain));
    REQUIRE(second.has_value());
    CHECK(second->repeat);
    CHECK(second->generation == 2);
    CHECK(s.backend.changes == 1);
}

TEST_CASE("resolution service: another action on a finished request is wrong_state, with the "
          "state",
          "[outbound_resolution]") {
    Harness h;
    REQUIRE(h.service.resolve(h.actor, h.command(ResolveAction::Abandon)).has_value());
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Delivered));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Abandoned);
    CHECK(h.counter("delivered", "refused") == "1");
    CHECK(h.rows.back().result == "denied");
}

TEST_CASE("resolution service: a stale attempt number is attempt_mismatch and changes nothing",
          "[outbound_resolution]") {
    Harness h;
    h.backend.head.attempt_no = 3;
    for (const auto action : {ResolveAction::Delivered, ResolveAction::SendAgain,
                              ResolveAction::Abandon}) {
        const auto r = h.service.resolve(h.actor, h.command(action));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::AttemptMismatch);
        REQUIRE(r.error().current_state.has_value());
        CHECK(*r.error().current_state == S::NeedsResolution);
    }
    CHECK(h.backend.head.state == S::NeedsResolution);
    CHECK(h.backend.head.generation == 1);
}

TEST_CASE("resolution service: cancel of a request that is being sent is in_flight",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.head.state = S::Sending;
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::InFlight);
    CHECK(retry_after_seconds(Err::InFlight) == 0);
    CHECK(h.backend.head.state == S::Sending);

    // The sender claimed it between the service's read and its change.
    Harness race;
    race.backend.head.state = S::Pending;
    race.backend.after_first_read = [](FakeBackend& b) { b.head.state = S::Sending; };
    const auto lost = race.service.cancel(race.actor, kId, std::nullopt);
    REQUIRE_FALSE(lost.has_value());
    CHECK(lost.error().error == Err::InFlight);
    // The request moved, but to a state a cancel does not take: no second change.
    CHECK(race.backend.cancels.size() == 1);

    for (const auto state : {S::Delivered, S::Dead, S::Expired, S::Abandoned, S::NeedsResolution}) {
        Harness other;
        other.backend.head.state = state;
        CHECK(error_of(other.service.cancel(other.actor, kId, std::nullopt)) == Err::WrongState);
    }
}

TEST_CASE("resolution service: a cancel does not end a dead request replayed since the read",
          "[outbound_resolution][outbound_replay][outbound_ordering]") {
    Harness h;
    h.make_dead();
    h.backend.keyed = true;
    // Another operator replays the head between this operator's read and its change: the request
    // is pending again, with the attempt number it had.
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::Pending;
        b.head.outcome_reason = std::string{reason::kOperatorReplayed};
        ++b.head.generation;
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Pending);
    // One change, made from what was read, and it applied nothing: the replay stands.
    REQUIRE(h.backend.cancels.size() == 1);
    CHECK(h.backend.cancels[0] == std::make_pair(S::Dead, std::int32_t{2}));
    CHECK(h.backend.head.state == S::Pending);
    CHECK(h.backend.head.generation == 2);
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "audit:denied"});
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].detail.find("from=dead") != std::string::npos);
    CHECK(h.rows[1].result == "denied");
    CHECK(h.rows[1].detail.find("reason=wrong_state") != std::string::npos);
    CHECK(h.rows[1].detail.find("state=pending") != std::string::npos);
    CHECK(h.rows[1].detail.find("changed_from") == std::string::npos);
    CHECK(h.counter("cancel", "refused") == "1");
}

TEST_CASE("resolution service: a cancel is made once more when the sender moved the request "
          "between the queued states",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.head.state = S::Pending;
    h.backend.head.outcome_reason.reset();
    // The sender claimed it, the attempt failed and it waits for the next one (attempt 3).
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::RetryWait;
        b.head.attempt_no = 3;
        b.head.outcome_reason = std::string{"upstream_unavailable"};
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    CHECK_FALSE(r->repeat);
    REQUIRE(h.backend.cancels.size() == 2);
    CHECK(h.backend.cancels[0] == std::make_pair(S::Pending, std::int32_t{2}));
    CHECK(h.backend.cancels[1] == std::make_pair(S::RetryWait, std::int32_t{3}));
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "change:cancel",
                                               "audit:success"});
    REQUIRE(h.rows.size() == 2);
    // The attempted row keeps what the first read saw; the outcome row says what it changed from.
    CHECK(h.rows[0].detail.find("from=pending") != std::string::npos);
    CHECK(h.rows[0].detail.find("attempt_no=2") != std::string::npos);
    CHECK(h.rows[0].detail.find("changed_from") == std::string::npos);
    CHECK(h.rows[1].detail.find("from=pending") != std::string::npos);
    CHECK(h.rows[1].detail.find("changed_from=retry_wait") != std::string::npos);
    CHECK(h.rows[1].detail.find("changed_attempt_no=3") != std::string::npos);
    CHECK(h.rows[1].detail.find("state=cancelled") != std::string::npos);
    CHECK(h.counter("cancel", "applied") == "1");
}

TEST_CASE("resolution service: a retried cancel stores the owed row of the fresh head first",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.head.state = S::Pending;
    h.backend.head.outcome_reason.reset();
    h.backend.head.audit_owed = false;
    // The sender's attempt ended in retry_wait with its outcome row still owed.
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::RetryWait;
        b.head.attempt_no = 3;
        b.head.outcome_reason = std::string{"upstream_unavailable"};
        b.head.audit_owed = true;
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "read:record",
                                               "audit:recorded", "mark", "change:cancel",
                                               "audit:success"});
    REQUIRE(h.rows.size() == 3);
    CHECK(h.rows[1].action == "outbound.request.outcome");
    CHECK(h.rows[1].detail.find("state=retry_wait") != std::string::npos);
    CHECK(h.rows[1].detail.find("attempt=3") != std::string::npos);
    REQUIRE(h.backend.marked.size() == 1);
    CHECK(h.backend.marked[0].second == 3);
    CHECK_FALSE(h.backend.head.audit_owed);
    CHECK(h.rows[2].detail.find("changed_from=retry_wait") != std::string::npos);

    // When that owed row cannot be stored, the second change is not made.
    Harness stuck;
    stuck.backend.head.state = S::Pending;
    stuck.backend.head.outcome_reason.reset();
    stuck.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::RetryWait;
        b.head.attempt_no = 3;
        b.head.outcome_reason = std::string{"upstream_unavailable"};
        b.head.audit_owed = true;
    };
    stuck.outcome_rows_refused = true;
    CHECK(error_of(stuck.service.cancel(stuck.actor, kId, std::nullopt)) == Err::Unavailable);
    CHECK(stuck.backend.cancels.size() == 1);
    CHECK(stuck.backend.head.state == S::RetryWait);
    CHECK(stuck.backend.head.audit_owed);
}

TEST_CASE("resolution service: a cancel of a request that keeps moving is made twice, then refused",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.head.state = S::Pending;
    h.backend.head.outcome_reason.reset();
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::RetryWait;
        b.head.attempt_no = 3;
    };
    // Before the second change the sender claims it again and it comes back to pending.
    h.backend.before_cancel = [](FakeBackend& b, int call) {
        if (call == 2) {
            b.head.state = S::Pending;
            b.head.attempt_no = 4;
        }
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Pending);
    // Exactly two changes: the first read's and the one retry's.
    REQUIRE(h.backend.cancels.size() == 2);
    CHECK(h.backend.cancels[1] == std::make_pair(S::RetryWait, std::int32_t{3}));
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "change:cancel",
                                               "audit:denied"});
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[1].detail.find("reason=wrong_state") != std::string::npos);
    CHECK(h.rows[1].detail.find("changed_from=retry_wait") != std::string::npos);
    CHECK(h.counter("cancel", "refused") == "1");
}

TEST_CASE("resolution service: send_again needs the duplicate risk confirmed",
          "[outbound_resolution]") {
    Harness h;
    auto command = h.command(ResolveAction::SendAgain);
    command.confirm_duplicate_risk = false;
    CHECK(error_of(h.service.resolve(h.actor, command)) == Err::DuplicateRiskUnconfirmed);
    CHECK(h.events.empty());
    CHECK(h.backend.changes == 0);
    CHECK(h.backend.head.state == S::NeedsResolution);

    command.confirm_duplicate_risk = true;
    const auto r = h.service.resolve(h.actor, command);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Pending);
    CHECK(r->generation == 2);
    // The lifetime is the default one: the submitted ttl is not kept.
    CHECK(h.backend.last_ttl == kDefaultTtl);
}

TEST_CASE("resolution service: input the service refuses is bad_request before anything is read "
          "or written",
          "[outbound_resolution]") {
    Harness h;
    auto bad_id = h.command(ResolveAction::Abandon);
    bad_id.id = "not-an-id";
    CHECK(error_of(h.service.resolve(h.actor, bad_id)) == Err::BadRequest);

    auto negative = h.command(ResolveAction::Abandon);
    negative.expected_attempt_no = -1;
    CHECK(error_of(h.service.resolve(h.actor, negative)) == Err::BadRequest);

    auto ref_on_abandon = h.command(ResolveAction::Abandon);
    ref_on_abandon.external_ref = "INC0012345";
    CHECK(error_of(h.service.resolve(h.actor, ref_on_abandon)) == Err::BadRequest);

    for (const std::string& ref : {std::string{}, std::string(kMaxExternalRefBytes + 1, 'a'),
                                   std::string{"a\0b", 3}, std::string{"a\nb"},
                                   std::string{"\xC3\x28"}}) {
        auto command = h.command(ResolveAction::Delivered);
        command.external_ref = ref;
        CHECK(error_of(h.service.resolve(h.actor, command)) == Err::BadRequest);
    }
    for (const std::string& note : {std::string(kMaxNoteBytes + 1, 'n'), std::string{"a\0b", 3},
                                    std::string{"line\nbreak"}}) {
        auto command = h.command(ResolveAction::Abandon);
        command.note = note;
        CHECK(error_of(h.service.resolve(h.actor, command)) == Err::BadRequest);
        CHECK(error_of(h.service.cancel(h.actor, kId, note)) == Err::BadRequest);
    }
    CHECK(error_of(h.service.cancel(h.actor, "x", std::nullopt)) == Err::BadRequest);

    Actor nobody = h.actor;
    nobody.principal.clear();
    CHECK(error_of(h.service.resolve(nobody, h.command(ResolveAction::Abandon))) ==
          Err::BadRequest);

    CHECK(h.events.empty());
    CHECK(h.backend.changes == 0);

    CHECK(valid_note(std::string(kMaxNoteBytes, 'n')));
    CHECK(valid_external_ref(std::string(kMaxExternalRefBytes, 'r')));
    CHECK_FALSE(valid_external_ref(""));
}

TEST_CASE("resolution service: unknown id and store faults map to not_found and unavailable",
          "[outbound_resolution]") {
    Harness missing;
    missing.backend.head_error = RequestError::NotFound;
    CHECK(error_of(missing.service.cancel(missing.actor, kId, std::nullopt)) == Err::NotFound);
    CHECK(missing.events.empty());

    for (const auto fault : {RequestError::DbError, RequestError::Unavailable, RequestError::Busy}) {
        Harness read_fault;
        read_fault.backend.head_error = fault;
        CHECK(error_of(read_fault.service.resolve(read_fault.actor,
                                                  read_fault.command(ResolveAction::Abandon))) ==
              Err::Unavailable);
        CHECK(read_fault.events.empty());

        Harness write_fault;
        write_fault.backend.change_error = fault;
        CHECK(error_of(write_fault.service.resolve(write_fault.actor,
                                                   write_fault.command(ResolveAction::Abandon))) ==
              Err::Unavailable);
        CHECK(write_fault.backend.head.state == S::NeedsResolution);
    }

    Harness closed;
    closed.backend.is_open = false;
    CHECK(error_of(closed.service.cancel(closed.actor, kId, std::nullopt)) == Err::Unavailable);
    CHECK(closed.events.empty());
}

TEST_CASE("resolution service: a reference and a note never reach a log-visible place other than "
          "the note's audit row",
          "[outbound_resolution]") {
    Harness h;
    auto command = h.command(ResolveAction::Delivered);
    command.external_ref = "INC0012345";
    command.note = "checked with the vendor";
    REQUIRE(h.service.resolve(h.actor, command).has_value());
    CHECK(h.backend.last_ref == "INC0012345");
    REQUIRE(h.rows.size() == 2);
    for (const auto& row : h.rows) {
        CHECK(row.detail.find("INC0012345") == std::string::npos);
        CHECK(row.detail.find("ref_set=true ref_len=10") != std::string::npos);
        CHECK(row.detail.find("note=") != std::string::npos);
        CHECK(row.principal == "operator-1");
        CHECK(row.target_id == kId);
    }
    const auto rendered = h.metrics.serialize();
    CHECK(rendered.find("INC0012345") == std::string::npos);
    CHECK(rendered.find("checked with the vendor") == std::string::npos);
}

TEST_CASE("resolution service: the attempted and outcome rows carry the request attribution",
          "[outbound_resolution]") {
    Harness h;
    h.actor.attribution = {"agent", "203.0.113.9", "curl/8", "sess-digest", "admin"};
    REQUIRE(h.service.resolve(h.actor, h.command(ResolveAction::Abandon)).has_value());
    REQUIRE(h.rows.size() == 2);
    for (const auto& row : h.rows) {
        CHECK(row.attribution.principal_class == "agent");
        CHECK(row.attribution.source_ip == "203.0.113.9");
        CHECK(row.attribution.user_agent == "curl/8");
        CHECK(row.attribution.session_id == "sess-digest");
        CHECK(row.attribution.principal_role == "admin");
    }
}

TEST_CASE("resolution service: a cancel carries the request attribution",
          "[outbound_resolution]") {
    Harness h;
    h.backend.head.state = S::RetryWait;
    h.actor.attribution = {"human", "198.51.100.4", "browser", "sess-2", "operator"};
    REQUIRE(h.service.cancel(h.actor, kId, std::nullopt).has_value());
    REQUIRE(h.rows.size() == 2);
    for (const auto& row : h.rows) {
        CHECK(row.attribution.principal_class == "human");
        CHECK(row.attribution.source_ip == "198.51.100.4");
        CHECK(row.attribution.principal_role == "operator");
    }
}

TEST_CASE("resolution service: the audit detail names the surface, token and approval of the call",
          "[outbound_resolution]") {
    Harness h;
    h.actor.surface = SubmitSurface::Mcp;
    h.actor.token_id = "tok-1";
    h.actor.approval_id = "appr-9";
    REQUIRE(h.service.resolve(h.actor, h.command(ResolveAction::Abandon)).has_value());
    REQUIRE_FALSE(h.rows.empty());
    CHECK(h.rows[0].detail.find("surface=mcp") != std::string::npos);
    CHECK(h.rows[0].detail.find("token=tok-1") != std::string::npos);
    CHECK(h.rows[0].detail.find("approval=appr-9") != std::string::npos);
    CHECK(h.rows[0].detail.find("action=abandon") != std::string::npos);
    CHECK(h.rows[0].detail.find("from=needs_resolution") != std::string::npos);
}

TEST_CASE("resolution service: action and error names are fixed", "[outbound_resolution]") {
    CHECK(resolve_action_from_name("delivered") == ResolveAction::Delivered);
    CHECK(resolve_action_from_name("send_again") == ResolveAction::SendAgain);
    CHECK(resolve_action_from_name("abandon") == ResolveAction::Abandon);
    CHECK_FALSE(resolve_action_from_name("replay").has_value());
    CHECK_FALSE(resolve_action_from_name("").has_value());
    for (std::size_t i = 0; i < static_cast<std::size_t>(Err::kCount); ++i) {
        const auto error = static_cast<Err>(i);
        CHECK(resolution_error_name(error) != "unknown");
        CHECK_FALSE(resolution_error_message(error).empty());
        const auto expected_hint = error == Err::Unavailable ? 5U
                                   : error == Err::QueueFull ? 30U
                                                             : 0U;
        CHECK(retry_after_seconds(error) == expected_hint);
    }
}

TEST_CASE("resolution service: an owed sender row is written, and its flag cleared, before the "
          "change",
          "[outbound_resolution]") {
    for (const auto action : {ResolveAction::Delivered, ResolveAction::SendAgain,
                              ResolveAction::Abandon}) {
        Harness h;
        h.backend.head.audit_owed = true;
        const auto r = h.service.resolve(h.actor, h.command(action));
        REQUIRE(r.has_value());
        const std::string change = std::string{"change:"} + std::string{resolve_action_name(action)};
        CHECK(h.events == std::vector<std::string>{"audit:attempted", "read:record",
                                                   "audit:recorded", "mark", change,
                                                   "audit:success"});
        REQUIRE(h.rows.size() == 3);
        // The owed row is the sender's outcome row for the earlier attempt, as it stood before
        // the change: needs_resolution, its own reason, its own attempt number.
        CHECK(h.rows[1].action == "outbound.request.outcome");
        CHECK(h.rows[1].result == "recorded");
        CHECK(h.rows[1].detail.find("state=needs_resolution") != std::string::npos);
        CHECK(h.rows[1].detail.find("reason=claim_lost_after_intent") != std::string::npos);
        CHECK(h.rows[1].detail.find("attempt=2") != std::string::npos);
        REQUIRE(h.backend.marked.size() == 1);
        CHECK(h.backend.marked[0].second == 2);
        // The flag is cleared for the reason the row was built from.
        REQUIRE(h.backend.marked_reasons.size() == 1);
        CHECK(h.backend.marked_reasons[0] == "claim_lost_after_intent");
        CHECK_FALSE(h.backend.head.audit_owed);
    }
}

TEST_CASE("resolution service: a flag the clear leaves set is never resolved over",
          "[outbound_resolution][outbound_probe]") {
    // The request holds another reason than the one the owed row was built from (the sweep of an
    // overdue check changed it): the clear answers false and the flag stays. The change then
    // matches nothing, the row is written once more for the reason now held, and a request that
    // still owes is refused, never resolved.
    for (const auto action :
         {ResolveAction::Delivered, ResolveAction::SendAgain, ResolveAction::Abandon}) {
        Harness h;
        h.backend.head.audit_owed = true;
        h.backend.mark_keeps_flag = true;
        const auto r = h.service.resolve(h.actor, h.command(action));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::WrongState);
        CHECK(h.backend.changes == 2);
        CHECK(h.backend.marked_reasons.size() == 2);
        CHECK(h.backend.head.state == S::NeedsResolution);
        CHECK(h.backend.head.generation == 1);
        CHECK(h.backend.head.audit_owed);
        CHECK(h.rows.size() == 4); // attempted, the owed row twice, the refusal
    }
}

TEST_CASE("resolution service: a cancel of a retry_wait request that owes its row writes it first",
          "[outbound_resolution]") {
    Harness h;
    h.backend.head.state = S::RetryWait;
    h.backend.head.outcome_reason = "upstream_unavailable";
    h.backend.head.audit_owed = true;
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "read:record", "audit:recorded",
                                               "mark", "change:cancel", "audit:success"});
    CHECK(h.rows[1].detail.find("state=retry_wait") != std::string::npos);
    CHECK(h.rows[1].detail.find("reason=upstream_unavailable") != std::string::npos);
}

TEST_CASE("resolution service: an owed row that cannot be stored changes nothing",
          "[outbound_resolution]") {
    Harness h;
    h.backend.head.audit_owed = true;
    h.outcome_rows_refused = true;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Delivered));
    CHECK(error_of(r) == Err::Unavailable);
    CHECK(h.backend.changes == 0);
    CHECK(h.backend.head.state == S::NeedsResolution);
    CHECK(h.backend.head.audit_owed);
    CHECK(h.backend.marked.empty());
    CHECK(h.counter("delivered", "failed") == "1");

    Harness m;
    m.backend.head.audit_owed = true;
    m.backend.mark_error = RequestError::DbError;
    CHECK(error_of(m.service.resolve(m.actor, m.command(ResolveAction::Abandon))) ==
          Err::Unavailable);
    CHECK(m.backend.changes == 0);
    CHECK(m.backend.head.state == S::NeedsResolution);
}

TEST_CASE("resolution service: a request that owes no row gets no extra row",
          "[outbound_resolution]") {
    Harness h;
    h.backend.head.audit_owed = false;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Abandon));
    REQUIRE(r.has_value());
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:abandon",
                                               "audit:success"});
    CHECK(h.backend.marked.empty());
}

// --- replay of a dead request
// ---------------------------------------------------------------------

namespace {
using Events = std::vector<std::string>;
// The reads of a replay's checks, which come after its `attempted` row.
const Events kReplayChecks = {"read:dropped", "read:attempts", "read:variables", "read:connection"};
const Events kAttempted = {"audit:attempted"};

Events concat(Events a, const Events& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}
} // namespace

TEST_CASE("resolution service: replay checks first, writes the attempted row, changes once, then "
          "writes the outcome row",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.actor.attribution = {"human", "198.51.100.4", "browser", "sess-2", "operator"};
    const auto command = h.replay_command();
    const auto r = h.service.replay(h.actor, command);
    REQUIRE(r.has_value());
    CHECK(h.events ==
          concat(concat(kAttempted, kReplayChecks), {"change:replay", "audit:success"}));
    CHECK(r->state == S::Pending);
    CHECK(r->generation == 2);
    CHECK_FALSE(r->repeat);
    CHECK(r->audit_persisted);
    CHECK(h.backend.replay_attempt == 2);
    // A replay gets the full default lifetime.
    CHECK(h.backend.replay_ttl == kDefaultTtl);
    CHECK(h.backend.head.outcome_reason == std::string{reason::kOperatorReplayed});
    REQUIRE(h.rows.size() == 2);
    for (const auto& row : h.rows) {
        CHECK(row.action == kReplayAuditAction);
        CHECK(row.target_id == kId);
        CHECK(row.attribution.principal_class == "human");
        // The token is not shown in a row.
        CHECK(row.detail.find(command.preview_token) == std::string::npos);
        CHECK(row.detail.find("action=replay") != std::string::npos);
    }
    CHECK(h.rows[0].result == "attempted");
    CHECK(h.rows[0].detail.find("from=dead") != std::string::npos);
    CHECK(h.rows[1].detail.find("state=pending generation=2") != std::string::npos);
    CHECK(h.counter("replay", "applied") == "1");
    CHECK(kReplayAuditAction == "outbound.request.replay");
}

TEST_CASE("resolution service: replay input the service refuses is bad_request before anything is "
          "read or written",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    auto bad_id = h.replay_command();
    bad_id.id = "not-an-id";
    CHECK(error_of(h.service.replay(h.actor, bad_id)) == Err::BadRequest);

    auto negative = h.replay_command();
    negative.expected_attempt_no = -1;
    CHECK(error_of(h.service.replay(h.actor, negative)) == Err::BadRequest);

    for (const std::string& token :
         {std::string{}, std::string(31, 'a'), std::string(33, 'a'), std::string(32, 'A'),
          std::string(32, 'g'), std::string(31, 'a') + "-"}) {
        auto command = h.replay_command();
        command.preview_token = token;
        CHECK(error_of(h.service.replay(h.actor, command)) == Err::BadRequest);
    }
    for (const std::string& note : {std::string(kMaxNoteBytes + 1, 'n'), std::string{"a\0b", 3},
                                    std::string{"line\nbreak"}}) {
        auto command = h.replay_command();
        command.note = note;
        CHECK(error_of(h.service.replay(h.actor, command)) == Err::BadRequest);
    }
    Actor nobody = h.actor;
    nobody.principal.clear();
    CHECK(error_of(h.service.replay(nobody, h.replay_command())) == Err::BadRequest);

    CHECK(h.events.empty());
    CHECK(h.backend.changes == 0);
    CHECK(h.counter("replay", "refused") == "12");
}

TEST_CASE("resolution service: replay of an unknown request or a store fault changes nothing",
          "[outbound_resolution][outbound_replay]") {
    Harness missing;
    missing.make_dead();
    missing.backend.head_error = RequestError::NotFound;
    CHECK(error_of(missing.service.replay(missing.actor, missing.replay_command())) ==
          Err::NotFound);
    CHECK(missing.events.empty());

    Harness fault;
    fault.make_dead();
    fault.backend.head_error = RequestError::DbError;
    CHECK(error_of(fault.service.replay(fault.actor, fault.replay_command())) == Err::Unavailable);
    CHECK(fault.counter("replay", "failed") == "1");

    Harness closed;
    closed.make_dead();
    closed.backend.is_open = false;
    CHECK(error_of(closed.service.replay(closed.actor, closed.replay_command())) ==
          Err::Unavailable);
    CHECK(closed.events.empty());

    for (const auto& arrange : std::vector<std::function<void(FakeBackend&)>>{
             [](FakeBackend& b) { b.dropped_error = RequestError::DbError; },
             [](FakeBackend& b) { b.dropped_error = RequestError::BadId; },
             [](FakeBackend& b) { b.attempts_error = RequestError::Unavailable; },
             [](FakeBackend& b) { b.variables_error = RequestError::DbError; },
             [](FakeBackend& b) { b.conn_error = ConnectionError::DbError; },
             [](FakeBackend& b) {
                 b.conn_error = ConnectionError::StoreUnavailable;
             }}) {
        Harness h;
        h.make_dead();
        arrange(h.backend);
        CHECK(error_of(h.service.replay(h.actor, h.replay_command())) == Err::Unavailable);
        // The attempted row is written first; the failed read leaves a failure row.
        REQUIRE(h.rows.size() == 2);
        CHECK(h.rows[0].result == "attempted");
        CHECK(h.rows[1].result == "failure");
        CHECK(h.backend.changes == 0);
    }

    Harness gone;
    gone.make_dead();
    gone.backend.variables_error = RequestError::NotFound;
    CHECK(error_of(gone.service.replay(gone.actor, gone.replay_command())) == Err::NotFound);
    CHECK(gone.rows.back().result == "failure");
}

TEST_CASE("resolution service: a replay of a request that is not dead is wrong_state, before any "
          "other check",
          "[outbound_resolution][outbound_replay]") {
    for (const auto state : {S::Pending, S::Sending, S::RetryWait, S::NeedsResolution, S::Delivered,
                             S::Expired, S::Cancelled, S::Abandoned}) {
        Harness h;
        h.make_dead();
        h.backend.head.state = state;
        h.backend.head.outcome_reason = std::string{reason::kOperatorCancelled};
        h.backend.dropped = true; // would be payload_expired if it were looked at
        const auto r = h.service.replay(h.actor, h.replay_command());
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::WrongState);
        REQUIRE(r.error().current_state.has_value());
        CHECK(*r.error().current_state == state);
        // An attempted row, then a denied row, and no read of the payload.
        CHECK(h.events == Events{"audit:attempted", "audit:denied"});
        REQUIRE(h.rows.size() == 2);
        CHECK(h.rows[1].detail.find("reason=wrong_state") != std::string::npos);
        CHECK(h.backend.changes == 0);
        CHECK(h.counter("replay", "refused") == "1");
    }
}

TEST_CASE("resolution service: a replay with a stale attempt number is attempt_mismatch, before "
          "the payload is looked at",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.backend.dropped = true;
    auto command = h.replay_command();
    command.expected_attempt_no = 1;
    const auto r = h.service.replay(h.actor, command);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::AttemptMismatch);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    CHECK(h.events == Events{"audit:attempted", "audit:denied"});
    CHECK(h.rows.back().detail.find("reason=attempt_mismatch") != std::string::npos);
    CHECK(h.backend.changes == 0);
}

TEST_CASE("resolution service: a replay after the payload was dropped is payload_expired, before "
          "the attempts are looked at",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.backend.dropped = true;
    h.backend.attempts = {Harness::settled(1, "ambiguous")}; // would be effect_unknown
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::PayloadExpired);
    CHECK_FALSE(r.error().refusal.has_value());
    CHECK(h.events == Events{"audit:attempted", "read:dropped", "audit:denied"});
    CHECK(h.rows.back().detail.find("reason=payload_expired") != std::string::npos);
    CHECK(h.backend.changes == 0);
    CHECK(h.counter("replay", "refused") == "1");
}

TEST_CASE("resolution service: a replay is refused effect_unknown when the latest attempt may "
          "have had an effect",
          "[outbound_resolution][outbound_replay]") {
    auto unsettled = Harness::settled(2, "rejected");
    unsettled.settled_at_ms.reset();
    auto no_result = Harness::settled(2, "rejected");
    no_result.result.reset();
    no_result.settled_at_ms.reset();
    auto late = Harness::settled(2, "rejected");
    late.late_result = true;
    for (const auto& latest : {unsettled, no_result, late, Harness::settled(2, "ambiguous"),
                               Harness::settled(2, "exception")}) {
        Harness h;
        h.make_dead();
        h.backend.attempts = {Harness::settled(1, "rejected"), latest};
        const auto command = h.replay_command(); // the token needs the connection
        h.backend.conn.reset();                  // would be not_replayable
        const auto r = h.service.replay(h.actor, command);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::EffectUnknown);
        CHECK(h.events ==
              Events{"audit:attempted", "read:dropped", "read:attempts", "audit:denied"});
        CHECK(h.rows.back().detail.find("reason=effect_unknown") != std::string::npos);
        CHECK(h.backend.changes == 0);
    }
    // The attempts are read in any order: the highest attempt number is the latest.
    Harness unordered;
    unordered.make_dead();
    unordered.backend.attempts = {Harness::settled(2, "rejected"),
                                  Harness::settled(1, "ambiguous")};
    CHECK(unordered.service.replay(unordered.actor, unordered.replay_command()).has_value());

    // Only the latest attempt counts: an earlier ambiguous one was resolved by a send again.
    Harness earlier;
    earlier.make_dead();
    earlier.backend.attempts = {Harness::settled(1, "ambiguous"), Harness::settled(2, "rejected")};
    CHECK(earlier.service.replay(earlier.actor, earlier.replay_command()).has_value());

    // The latest attempt row counts only when it belongs to the request's latest claim. An
    // ambiguous attempt 1 was settled by a send again, and claim 2 was refused before the send,
    // so no row 2 exists and the request died with attempt number 2: the replay goes ahead.
    Harness refused_claim;
    refused_claim.make_dead();
    REQUIRE(refused_claim.backend.head.attempt_no == 2);
    refused_claim.backend.attempts = {Harness::settled(1, "ambiguous")};
    CHECK(refused_claim.service.replay(refused_claim.actor, refused_claim.replay_command())
              .has_value());
    // The same for an attempt 1 with no settled result and for a late one.
    for (const bool late : {false, true}) {
        Harness h;
        h.make_dead();
        auto row = Harness::settled(1, "rejected");
        if (late)
            row.late_result = true;
        else
            row.settled_at_ms.reset();
        h.backend.attempts = {row};
        CHECK(h.service.replay(h.actor, h.replay_command()).has_value());
    }

    // A request refused before any send has no attempt at all.
    Harness unsent;
    unsent.make_dead();
    unsent.backend.head.attempt_no = 0;
    unsent.backend.attempts.clear();
    auto command = unsent.replay_command();
    command.expected_attempt_no = 0;
    CHECK(unsent.service.replay(unsent.actor, command).has_value());
}

TEST_CASE("resolution service: a replay the sender would refuse is not_replayable, with the "
          "refusal, and writes nothing",
          "[outbound_resolution][outbound_replay]") {
    struct Case {
        PreviewRefusal refusal;
        std::function<void(FakeBackend&)> arrange;
    };
    const std::vector<Case> cases = {
        {PreviewRefusal::ConnectionRemoved,
         [](FakeBackend& b) {
             b.conn.reset();
         }},
        {PreviewRefusal::DefinitionNotAllowed,
         [](FakeBackend& b) {
             b.conn->spec.allowed.clear();
         }},
    };
    for (const auto& c : cases) {
        Harness h;
        h.make_dead();
        const auto command = h.replay_command(); // the token of the request as it was
        c.arrange(h.backend);
        const auto r = h.service.replay(h.actor, command);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::NotReplayable);
        REQUIRE(r.error().refusal.has_value());
        CHECK(*r.error().refusal == c.refusal);
        REQUIRE(r.error().current_state.has_value());
        CHECK(*r.error().current_state == S::Dead);
        CHECK(h.events == concat(concat(kAttempted, kReplayChecks), {"audit:denied"}));
        REQUIRE(h.rows.size() == 2);
        CHECK(h.rows[1].result == "denied");
        CHECK(h.rows[1].detail.find("reason=not_replayable") != std::string::npos);
        CHECK(h.rows[1].detail.find("refusal=" + std::string{preview_refusal_name(c.refusal)}) !=
              std::string::npos);
        CHECK(h.backend.changes == 0);
        CHECK(h.counter("replay", "refused") == "1");
    }
}

TEST_CASE("resolution service: a replay of a request whose variables are gone is payload_expired",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    const auto command = h.replay_command();
    // The payload-dropped column still reads false; the record has no variables, and the preview
    // refuses it as the sender would.
    h.backend.strip_variables = true;
    const auto r = h.service.replay(h.actor, command);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::PayloadExpired);
    CHECK(h.rows.back().result == "denied");
    CHECK(h.backend.changes == 0);
}

TEST_CASE("resolution service: a paused connection does not refuse a replay",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.backend.conn->paused = true;
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE(r.has_value());
    CHECK(r->state == S::Pending);
    CHECK(h.backend.changes == 1);
    CHECK(h.counter("replay", "applied") == "1");
}

TEST_CASE("resolution service: a replay with a token that does not match the request is "
          "preview_stale and writes nothing",
          "[outbound_resolution][outbound_replay]") {
    // A token of no request, one minted for the current generation (not the next), and one minted
    // before the connection changed.
    Harness zero;
    zero.make_dead();
    auto command = zero.replay_command();
    command.preview_token = std::string(32, '0');
    const auto r = zero.service.replay(zero.actor, command);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::PreviewStale);
    CHECK(zero.events == concat(concat(kAttempted, kReplayChecks), {"audit:denied"}));
    CHECK(zero.rows.back().detail.find("reason=preview_stale") != std::string::npos);
    CHECK(zero.backend.changes == 0);
    CHECK(zero.counter("replay", "refused") == "1");

    Harness current;
    current.make_dead();
    command = current.replay_command();
    command.preview_token = current.token(0);
    CHECK(error_of(current.service.replay(current.actor, command)) == Err::PreviewStale);

    Harness moved;
    moved.make_dead();
    command = moved.replay_command();
    ++moved.backend.conn->revision;
    CHECK(error_of(moved.service.replay(moved.actor, command)) == Err::PreviewStale);
    CHECK(moved.backend.changes == 0);
}

TEST_CASE("resolution service: a repeat of an applied replay is a success that changes and audits "
          "nothing, even though its token is now stale",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    const auto command = h.replay_command();
    REQUIRE(h.service.replay(h.actor, command).has_value());
    const auto rows_before = h.rows.size();
    const auto events_before = h.events.size();
    const auto again = h.service.replay(h.actor, command);
    REQUIRE(again.has_value());
    CHECK(again->repeat);
    CHECK(again->state == S::Pending);
    CHECK(again->generation == 2);
    CHECK(h.rows.size() == rows_before);
    CHECK(h.events.size() == events_before);
    CHECK(h.backend.changes == 1);
    CHECK(h.counter("replay", "repeat") == "1");

    // Another attempt number is not a repeat: the request is no longer dead.
    auto other = command;
    other.expected_attempt_no = 3;
    CHECK(error_of(h.service.replay(h.actor, other)) == Err::WrongState);
}

TEST_CASE("resolution service: a replay's owed sender row is written, and its flag cleared, "
          "before the change",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.backend.head.audit_owed = true;
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE(r.has_value());
    CHECK(h.events ==
          concat(concat(kAttempted, kReplayChecks),
                 {"read:record", "audit:recorded", "mark", "change:replay", "audit:success"}));
    REQUIRE(h.rows.size() == 3);
    CHECK(h.rows[1].action == "outbound.request.outcome");
    CHECK(h.rows[1].detail.find("state=dead") != std::string::npos);
    CHECK(h.rows[1].detail.find("reason=rejected_by_vendor") != std::string::npos);
    CHECK(h.rows[1].detail.find("attempt=2") != std::string::npos);
    REQUIRE(h.backend.marked.size() == 1);
    CHECK(h.backend.marked[0].second == 2);

    Harness refused;
    refused.make_dead();
    refused.backend.head.audit_owed = true;
    refused.outcome_rows_refused = true;
    CHECK(error_of(refused.service.replay(refused.actor, refused.replay_command())) ==
          Err::Unavailable);
    CHECK(refused.backend.changes == 0);
    CHECK(refused.backend.head.state == S::Dead);
    CHECK(refused.backend.marked.empty());

    Harness no_flag_clear;
    no_flag_clear.make_dead();
    no_flag_clear.backend.head.audit_owed = true;
    no_flag_clear.backend.mark_error = RequestError::DbError;
    CHECK(error_of(no_flag_clear.service.replay(
              no_flag_clear.actor, no_flag_clear.replay_command())) == Err::Unavailable);
    CHECK(no_flag_clear.backend.changes == 0);
}

TEST_CASE("resolution service: a replay whose first change misses because the request became "
          "owed is made again after the owed row is written",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    // The first read and the checks show a request that owes nothing; before the change the
    // sender's row became owed, which the store's replay does not match.
    h.backend.after_first_variables_read = [](FakeBackend& b) {
        b.head.audit_owed = true;
    };
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE(r.has_value());
    CHECK(r->state == S::Pending);
    CHECK(h.events == concat(concat(kAttempted, kReplayChecks),
                             {"change:replay", "read:record", "audit:recorded", "mark",
                              "change:replay", "audit:success"}));
    CHECK(h.backend.changes == 2);
    REQUIRE(h.rows.size() == 3);
    CHECK(h.rows[0].result == "attempted");
    CHECK(h.rows[1].action == "outbound.request.outcome");
    CHECK(h.rows[1].detail.find("state=dead") != std::string::npos);
    CHECK(h.rows[1].detail.find("attempt=2") != std::string::npos);
    CHECK(h.rows[2].action == kReplayAuditAction);
    CHECK(h.rows[2].result == "success");
    // The request is in the state and attempt the first read showed.
    CHECK(h.rows[2].detail.find("changed_from") == std::string::npos);
    REQUIRE(h.backend.marked.size() == 1);
    CHECK_FALSE(h.backend.head.audit_owed);
    CHECK(h.counter("replay", "applied") == "1");
}

TEST_CASE("resolution service: a miss on a request whose generation is not the one first read is "
          "refused, with one change and no owed row",
          "[outbound_resolution][outbound_replay]") {
    // Only an operator's replay or send again raises the generation, so a request at another
    // generation is not the one this operator read. It owes its row and would otherwise match a
    // second change.
    Harness replay;
    replay.make_dead();
    replay.backend.after_first_variables_read = [](FakeBackend& b) {
        b.head.audit_owed = true;
        b.head.generation = 2;
    };
    const auto r = replay.service.replay(replay.actor, replay.replay_command());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    CHECK(replay.backend.changes == 1);
    CHECK(replay.backend.marked.empty());
    CHECK(replay.backend.head.state == S::Dead);
    CHECK(replay.backend.head.audit_owed);
    CHECK(replay.events == concat(concat(kAttempted, kReplayChecks),
                                  {"change:replay", "read:dropped", "audit:denied"}));
    CHECK(replay.rows.back().result == "denied");
    CHECK(replay.counter("replay", "refused") == "1");

    // The same for each resolve action: refused as the fresh read dictates (here the request is
    // in `needs_resolution` with the attempt number the caller saw, so WrongState).
    for (const auto action :
         {ResolveAction::Delivered, ResolveAction::SendAgain, ResolveAction::Abandon}) {
        Harness h;
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.audit_owed = true;
            b.head.generation = 2;
        };
        const auto resolved = h.service.resolve(h.actor, h.command(action));
        REQUIRE_FALSE(resolved.has_value());
        CHECK(resolved.error().error == Err::WrongState);
        const std::string change =
            std::string{"change:"} + std::string{resolve_action_name(action)};
        CHECK(h.events == std::vector<std::string>{"audit:attempted", change, "audit:denied"});
        CHECK(h.backend.changes == 1);
        CHECK(h.backend.marked.empty());
        CHECK(h.backend.head.audit_owed);
    }
}

TEST_CASE("resolution service: a replay whose attempted row cannot be stored changes nothing",
          "[outbound_resolution][outbound_replay]") {
    Harness down;
    down.make_dead();
    down.audit_down = true;
    CHECK(error_of(down.service.replay(down.actor, down.replay_command())) == Err::Unavailable);
    // The attempted row is the first thing written: nothing else is read or changed.
    CHECK(down.events == kAttempted);
    CHECK(down.backend.changes == 0);
    CHECK(down.backend.head.state == S::Dead);
    CHECK(down.counter("replay", "failed") == "1");

    Harness throws;
    throws.make_dead();
    throws.audit_throws = true;
    CHECK(error_of(throws.service.replay(throws.actor, throws.replay_command())) ==
          Err::Unavailable);
    CHECK(throws.backend.changes == 0);
}

TEST_CASE("resolution service: a replay whose outcome row cannot be stored is counted and the "
          "change stands",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.fail_from_second = true;
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE(r.has_value());
    CHECK(r->state == S::Pending);
    CHECK_FALSE(r->audit_persisted);
    CHECK(h.backend.changes == 1);
    CHECK(h.metrics
              .counter(std::string{kResolutionAuditFailuresMetric},
                       {{"action", std::string{kReplayAuditAction}}})
              .value() == 1.0);
    CHECK(h.counter("replay", "applied") == "1");
}

TEST_CASE("resolution service: a replay over a queue cap is queue_full, with the submit's hint",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.backend.queue_full = true;
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::QueueFull);
    CHECK(retry_after_seconds(Err::QueueFull) == kQueueFullRetrySeconds);
    CHECK(resolution_error_name(Err::QueueFull) == "queue_full");
    CHECK(h.backend.head.state == S::Dead);
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[0].result == "attempted");
    CHECK(h.rows[1].result == "failure");
    CHECK(h.rows[1].detail.find("reason=queue_full") != std::string::npos);
    CHECK(h.counter("replay", "refused") == "1");
}

TEST_CASE("resolution service: a store that answers busy or not found at the replay's change is "
          "mapped as for every other action",
          "[outbound_resolution][outbound_replay]") {
    // Busy (a lock or statement wait) is the store being unavailable, with the store hint.
    Harness busy;
    busy.make_dead();
    busy.backend.change_error = RequestError::Busy;
    const auto r = busy.service.replay(busy.actor, busy.replay_command());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::Unavailable);
    CHECK(retry_after_seconds(r.error().error) == kStoreUnavailableRetrySeconds);
    CHECK(busy.backend.head.state == S::Dead);
    CHECK(busy.rows.back().result == "failure");
    CHECK(busy.counter("replay", "failed") == "1");

    // The request vanished between the checks and the change.
    Harness vanished;
    vanished.make_dead();
    vanished.backend.change_error = RequestError::NotFound;
    CHECK(error_of(vanished.service.replay(vanished.actor, vanished.replay_command())) ==
          Err::NotFound);
    CHECK(vanished.counter("replay", "refused") == "1");
}

TEST_CASE("resolution service: a change whose commit is not confirmed is outcome_unknown for all "
          "five actions, not unavailable",
          "[outbound_resolution][outbound_replay][outcome_unknown]") {
    struct Row {
        const char* label;
        std::function<void(Harness&)> prepare;
        std::function<ResolutionService::Result<ResolutionResult>(Harness&)> act;
        S before;
    };
    const std::vector<Row> rows = {
        {"cancel",
         [](Harness& h) {
             h.backend.head.state = S::Pending;
             h.backend.head.attempt_no = 1;
         },
         [](Harness& h) { return h.service.cancel(h.actor, kId, std::nullopt); }, S::Pending},
        {"delivered", [](Harness&) {},
         [](Harness& h) { return h.service.resolve(h.actor, h.command(ResolveAction::Delivered)); },
         S::NeedsResolution},
        {"send_again", [](Harness&) {},
         [](Harness& h) { return h.service.resolve(h.actor, h.command(ResolveAction::SendAgain)); },
         S::NeedsResolution},
        {"abandon", [](Harness&) {},
         [](Harness& h) { return h.service.resolve(h.actor, h.command(ResolveAction::Abandon)); },
         S::NeedsResolution},
        {"replay", [](Harness& h) { h.make_dead(); },
         [](Harness& h) { return h.service.replay(h.actor, h.replay_command()); }, S::Dead},
    };
    for (const auto& row : rows) {
        INFO(row.label);
        Harness h;
        row.prepare(h);
        h.backend.change_error = RequestError::OutcomeUnknown;
        const auto reads_before = h.backend.head_reads;
        const auto r = row.act(h);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::OutcomeUnknown);
        CHECK_FALSE(r.error().current_state.has_value());
        CHECK_FALSE(r.error().refusal.has_value());
        // The `attempted` row, then a `failure` row that names the reason: never `success`, and no
        // second row.
        REQUIRE(h.rows.size() == 2);
        CHECK(h.rows[0].result == "attempted");
        CHECK(h.rows[1].result == "failure");
        CHECK(h.rows[1].detail.find(" reason=outcome_unknown") != std::string::npos);
        CHECK(h.counter(row.label, "failed") == "1");
        CHECK(h.counter(row.label, "refused") == "0");
        // One change, no second try, and no read of the request after it: the caller reads it.
        std::size_t changes = 0;
        for (const auto& event : h.events) {
            if (event.rfind("change:", 0) == 0)
                ++changes;
        }
        CHECK(changes == 1);
        CHECK(h.backend.head_reads == reads_before + 1);
        // The fake kept the request as it was.
        CHECK(h.backend.head.state == row.before);
    }
    // No wait helps, and the answer is a name of its own, not the plain unavailable one.
    CHECK(retry_after_seconds(Err::OutcomeUnknown) == 0);
    CHECK(resolution_error_name(Err::OutcomeUnknown) == "outcome_unknown");
    CHECK(resolution_error_message(Err::OutcomeUnknown) ==
          "it is not known whether the change was made");
    CHECK(resolution_error_name(Err::Unavailable) == "unavailable");
}

TEST_CASE("resolution service: a request that moves between the replay's checks and its change is "
          "refused as the guard finds it",
          "[outbound_resolution][outbound_replay]") {
    // Another call replayed it first.
    Harness repeat;
    repeat.make_dead();
    repeat.backend.after_first_variables_read = [](FakeBackend& b) {
        b.head.state = S::Pending;
        b.head.generation = 2;
        b.head.outcome_reason = std::string{reason::kOperatorReplayed};
    };
    const auto again = repeat.service.replay(repeat.actor, repeat.replay_command());
    REQUIRE(again.has_value());
    CHECK(again->repeat);
    CHECK(repeat.rows.back().result == "success");

    // The sender or an operator moved it on.
    Harness moved;
    moved.make_dead();
    moved.backend.after_first_variables_read = [](FakeBackend& b) {
        b.head.state = S::Cancelled;
    };
    const auto wrong = moved.service.replay(moved.actor, moved.replay_command());
    REQUIRE_FALSE(wrong.has_value());
    CHECK(wrong.error().error == Err::WrongState);
    REQUIRE(wrong.error().current_state.has_value());
    CHECK(*wrong.error().current_state == S::Cancelled);
    CHECK(moved.rows.back().result == "denied");

    Harness attempt;
    attempt.make_dead();
    attempt.backend.after_first_variables_read = [](FakeBackend& b) {
        b.head.attempt_no = 3;
    };
    CHECK(error_of(attempt.service.replay(attempt.actor, attempt.replay_command())) ==
          Err::AttemptMismatch);

    // The payload was dropped after the check.
    Harness dropped;
    dropped.make_dead();
    dropped.backend.after_first_variables_read = [](FakeBackend& b) {
        b.dropped = true;
    };
    CHECK(error_of(dropped.service.replay(dropped.actor, dropped.replay_command())) ==
          Err::PayloadExpired);
    CHECK(dropped.backend.head.state == S::Dead);
    CHECK(dropped.rows.back().result == "denied");
    CHECK(dropped.rows.back().detail.find("reason=payload_expired") != std::string::npos);
}

// --- preview
// ---------------------------------------------------------------------------------------

TEST_CASE("resolution service: a preview shows the next send and writes no audit row",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.make_dead();
    h.audit_down = true; // a preview does not need the audit store
    const auto p = h.service.preview(h.actor, kId, kOwnScope);
    REQUIRE(p.has_value());
    CHECK(p->request_id == kId);
    CHECK(p->state == S::Dead);
    CHECK(p->next_generation == 2);
    CHECK_FALSE(p->paused);
    // The token it carries is the one a replay of this request takes.
    CHECK(p->preview_token == h.token());
    CHECK(h.events == Events{"read:dropped", "read:variables", "read:connection"});
    CHECK(h.rows.empty());
    CHECK(h.backend.changes == 0);
    CHECK(h.counter("preview", "applied") == "1");

    // The same token replays it.
    h.audit_down = false;
    auto command = h.replay_command();
    command.preview_token = p->preview_token;
    CHECK(h.service.replay(h.actor, command).has_value());
}

TEST_CASE("resolution service: a preview works on a needs_resolution request and shows a paused "
          "connection",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.conn->paused = true;
    const auto p = h.service.preview(h.actor, kId, kOwnScope);
    REQUIRE(p.has_value());
    CHECK(p->state == S::NeedsResolution);
    CHECK(p->next_generation == 2);
    CHECK(p->paused);
}

TEST_CASE("resolution service: a preview of a request no action works on is wrong_state",
          "[outbound_resolution][outbound_replay]") {
    for (const auto state : {S::Pending, S::Sending, S::RetryWait, S::Delivered, S::Expired,
                             S::Cancelled, S::Abandoned}) {
        Harness h;
        h.backend.head.state = state;
        const auto p = h.service.preview(h.actor, kId, kOwnScope);
        REQUIRE_FALSE(p.has_value());
        CHECK(p.error().error == Err::WrongState);
        REQUIRE(p.error().current_state.has_value());
        CHECK(*p.error().current_state == state);
        CHECK(h.counter("preview", "refused") == "1");
        CHECK(h.rows.empty());
    }
}

TEST_CASE("resolution service: a preview refuses what the sender would refuse and what the store "
          "cannot answer",
          "[outbound_resolution][outbound_replay]") {
    Harness removed;
    removed.make_dead();
    removed.backend.conn.reset();
    const auto p = removed.service.preview(removed.actor, kId, kOwnScope);
    REQUIRE_FALSE(p.has_value());
    CHECK(p.error().error == Err::NotReplayable);
    REQUIRE(p.error().refusal.has_value());
    CHECK(*p.error().refusal == PreviewRefusal::ConnectionRemoved);

    Harness not_allowed;
    not_allowed.make_dead();
    not_allowed.backend.conn->spec.allowed.clear();
    const auto q = not_allowed.service.preview(not_allowed.actor, kId, kOwnScope);
    REQUIRE_FALSE(q.has_value());
    REQUIRE(q.error().refusal.has_value());
    CHECK(*q.error().refusal == PreviewRefusal::DefinitionNotAllowed);

    Harness stripped;
    stripped.make_dead();
    stripped.backend.strip_variables = true;
    CHECK(error_of_preview(stripped.service.preview(stripped.actor, kId, kOwnScope)) ==
          Err::PayloadExpired);

    // The store says the payload was dropped: payload_expired, as for a replay.
    Harness dropped;
    dropped.make_dead();
    dropped.backend.dropped = true;
    CHECK(error_of_preview(dropped.service.preview(dropped.actor, kId, kOwnScope)) ==
          Err::PayloadExpired);
    CHECK(dropped.rows.empty());

    Harness dropped_missing;
    dropped_missing.make_dead();
    dropped_missing.backend.dropped_error = RequestError::NotFound;
    CHECK(error_of_preview(
              dropped_missing.service.preview(dropped_missing.actor, kId, kOwnScope)) ==
          Err::NotFound);

    Harness dropped_fault;
    dropped_fault.make_dead();
    dropped_fault.backend.dropped_error = RequestError::DbError;
    CHECK(error_of_preview(dropped_fault.service.preview(dropped_fault.actor, kId, kOwnScope)) ==
          Err::Unavailable);

    Harness missing;
    missing.make_dead();
    missing.backend.variables_error = RequestError::NotFound;
    CHECK(error_of_preview(missing.service.preview(missing.actor, kId, kOwnScope)) ==
          Err::NotFound);

    Harness fault;
    fault.make_dead();
    fault.backend.variables_error = RequestError::DbError;
    CHECK(error_of_preview(fault.service.preview(fault.actor, kId, kOwnScope)) == Err::Unavailable);
    CHECK(fault.counter("preview", "failed") == "1");

    Harness conn_fault;
    conn_fault.make_dead();
    conn_fault.backend.conn_error = ConnectionError::DbError;
    CHECK(error_of_preview(conn_fault.service.preview(conn_fault.actor, kId, kOwnScope)) ==
          Err::Unavailable);

    Harness closed;
    closed.make_dead();
    closed.backend.is_open = false;
    CHECK(error_of_preview(closed.service.preview(closed.actor, kId, kOwnScope)) ==
          Err::Unavailable);
    CHECK(closed.events.empty());

    Harness bad;
    bad.make_dead();
    CHECK(error_of_preview(bad.service.preview(bad.actor, "not-an-id", kOwnScope)) ==
          Err::BadRequest);
    Actor nobody = bad.actor;
    nobody.principal.clear();
    CHECK(error_of_preview(bad.service.preview(nobody, kId, kOwnScope)) == Err::BadRequest);
    CHECK(bad.events.empty());
}

// --- the preview and the read scope
// -------------------------------------------------------------------

namespace {

/// Everything a caller or an operator of the service can see of a refused preview.
struct SeenRefusal {
    Err error = Err::kCount;
    std::optional<S> state;
    std::optional<PreviewRefusal> refusal;
    std::string applied, refused, failed;
    std::size_t audit_rows = 0;
    bool operator==(const SeenRefusal&) const = default;
};

SeenRefusal refusal_seen(Harness& h, const RequestReadScope& scope) {
    const auto p = h.service.preview(h.actor, kId, scope);
    REQUIRE_FALSE(p.has_value());
    return {p.error().error,
            p.error().current_state,
            p.error().refusal,
            h.counter("preview", "applied"),
            h.counter("preview", "refused"),
            h.counter("preview", "failed"),
            h.rows.size()};
}

/// Makes the request what the store answers for an id nobody submitted: nothing to read, from the
/// first read, the head.
void make_unknown(Harness& h) {
    h.make_dead();
    h.backend.head_error = RequestError::NotFound;
    h.backend.dropped_error = RequestError::NotFound;
    h.backend.variables_error = RequestError::NotFound;
}

} // namespace

TEST_CASE("resolution service: a preview reads under the scope it is given, and the scope is not "
          "widened",
          "[outbound_resolution][outbound_replay][outbound_read_scope]") {
    Harness own;
    own.make_dead();
    const auto p = own.service.preview(own.actor, kId, kOwnScope);
    REQUIRE(p.has_value());
    CHECK(p->request_id == kId);
    REQUIRE(own.backend.variables_scopes.size() == 1);
    CHECK(own.backend.variables_scopes[0] == std::optional<std::string>{"alice"});

    // The actor is not the scope: the scope is whatever the caller's gate decided.
    Harness carol;
    carol.make_dead();
    carol.backend.owner = "carol";
    CHECK(carol.service.preview(carol.actor, kId, RequestReadScope::own("carol")).has_value());
    REQUIRE(carol.backend.variables_scopes.size() == 1);
    CHECK(carol.backend.variables_scopes[0] == std::optional<std::string>{"carol"});

    // An all scope reads another submitter's request.
    Harness all;
    all.make_dead();
    all.backend.owner = "bob";
    const auto q = all.service.preview(all.actor, kId, RequestReadScope::all());
    REQUIRE(q.has_value());
    REQUIRE(all.backend.variables_scopes.size() == 1);
    CHECK_FALSE(all.backend.variables_scopes[0].has_value());
}

TEST_CASE("resolution service: another submitter's request previews as an unknown id does, in "
          "every field",
          "[outbound_resolution][outbound_replay][outbound_read_scope]") {
    Harness unknown;
    make_unknown(unknown);
    const auto want = refusal_seen(unknown, kOwnScope);
    CHECK(want.error == Err::NotFound);
    CHECK_FALSE(want.state.has_value());
    CHECK_FALSE(want.refusal.has_value());

    // Control: a refusal that is not an unknown id reads differently, so the comparison can fail.
    Harness wrong_state;
    wrong_state.backend.head.state = S::Pending;
    CHECK_FALSE(refusal_seen(wrong_state, kOwnScope) == want);

    Harness foreign;
    foreign.make_dead();
    foreign.backend.owner = "bob";
    CHECK(refusal_seen(foreign, kOwnScope) == want);

    // Its payload was dropped: not payload_expired.
    Harness foreign_dropped;
    foreign_dropped.make_dead();
    foreign_dropped.backend.owner = "bob";
    foreign_dropped.backend.dropped = true;
    CHECK(refusal_seen(foreign_dropped, kOwnScope) == want);

    // Its row cannot be read: not unavailable.
    Harness foreign_unreadable;
    foreign_unreadable.make_dead();
    foreign_unreadable.backend.owner = "bob";
    foreign_unreadable.backend.variables_error = RequestError::UnreadableRow;
    CHECK(refusal_seen(foreign_unreadable, kOwnScope) == want);

    // The same two faults on the caller's own request are told apart.
    Harness own_dropped;
    own_dropped.make_dead();
    own_dropped.backend.dropped = true;
    CHECK(refusal_seen(own_dropped, kOwnScope).error == Err::PayloadExpired);
    Harness own_unreadable;
    own_unreadable.make_dead();
    own_unreadable.backend.variables_error = RequestError::UnreadableRow;
    CHECK(refusal_seen(own_unreadable, kOwnScope).error == Err::Unavailable);

    // Another submitter's request reads as unknown under a scope of the empty name, too.
    Harness empty_name;
    empty_name.make_dead();
    CHECK(refusal_seen(empty_name, RequestReadScope::own("")) == want);
}

TEST_CASE("resolution service: another submitter's request whose check is open or found more "
          "than one row previews as an unknown id does",
          "[outbound_resolution][outbound_replay][outbound_probe][outbound_read_scope]") {
    Harness unknown;
    make_unknown(unknown);
    const auto want = refusal_seen(unknown, kOwnScope);
    CHECK(want.error == Err::NotFound);
    CHECK_FALSE(want.state.has_value());

    struct Shape {
        const char* name;
        bool dead;
        bool check_open;
        bool duplicate_found;
        Err refusal; ///< what the request's own submitter, or an all scope, is told
    };
    const Shape shapes[] = {
        {"needs_resolution, check open", false, true, false, Err::CheckOpen},
        {"needs_resolution, check found more than one row", false, false, true,
         Err::DuplicateFound},
        {"dead, check found more than one row", true, false, true, Err::DuplicateFound},
    };
    const auto build = [](Harness& h, const Shape& shape, const char* owner) {
        if (shape.dead)
            h.make_dead();
        h.backend.head.check_open = shape.check_open;
        h.backend.head.duplicate_found = shape.duplicate_found;
        h.backend.owner = owner;
    };
    for (const auto& shape : shapes) {
        INFO(shape.name);
        // Another submitter's request: nothing but an unknown id's answer, with no state, the
        // same counts and no audit row, and nothing of it was read after the scoped head.
        Harness foreign;
        build(foreign, shape, "bob");
        CHECK(refusal_seen(foreign, kOwnScope) == want);
        CHECK(foreign.backend.head_scopes ==
              std::vector<std::optional<std::string>>{std::optional<std::string>{"alice"}});
        CHECK(foreign.backend.variables_scopes.empty());
        CHECK(foreign.events.empty());

        // Controls: the submitter and an all scope are told the check state.
        Harness own;
        build(own, shape, "alice");
        const auto own_seen = refusal_seen(own, kOwnScope);
        CHECK(own_seen.error == shape.refusal);
        CHECK(own_seen.state.has_value());
        CHECK_FALSE(own_seen == want);

        Harness all;
        build(all, shape, "bob");
        const auto all_seen = refusal_seen(all, RequestReadScope::all());
        CHECK(all_seen.error == shape.refusal);
        CHECK(all_seen.state.has_value());
        REQUIRE(all.backend.head_scopes.size() == 1);
        CHECK_FALSE(all.backend.head_scopes[0].has_value());
    }
}

TEST_CASE("resolution service: replay and send_again act on another submitter's request",
          "[outbound_resolution][outbound_replay][outbound_read_scope]") {
    Harness replay;
    replay.make_dead();
    replay.backend.owner = "bob";
    const auto replayed = replay.service.replay(replay.actor, replay.replay_command());
    REQUIRE(replayed.has_value());
    CHECK(replay.backend.changes == 1);
    REQUIRE_FALSE(replay.backend.variables_scopes.empty());
    for (const auto& scope : replay.backend.variables_scopes)
        CHECK_FALSE(scope.has_value());

    Harness again;
    again.backend.owner = "bob";
    auto command = again.command(ResolveAction::SendAgain);
    command.preview_token = again.token();
    const auto resolved = again.service.resolve(again.actor, command);
    REQUIRE(resolved.has_value());
    CHECK(again.backend.changes == 1);
    REQUIRE_FALSE(again.backend.variables_scopes.empty());
    for (const auto& scope : again.backend.variables_scopes)
        CHECK_FALSE(scope.has_value());
}

// --- the preview token on send_again
// ----------------------------------------------------------------

TEST_CASE("resolution service: send_again checks the preview token when it is given",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    auto command = h.command(ResolveAction::SendAgain);
    command.preview_token = h.token();
    const auto r = h.service.resolve(h.actor, command);
    REQUIRE(r.has_value());
    CHECK(r->generation == 2);
    CHECK(h.events == Events{"audit:attempted", "read:dropped", "read:variables", "read:connection",
                             "change:send_again", "audit:success"});
    CHECK(h.counter("send_again", "applied") == "1");

    Harness stale;
    auto old = stale.command(ResolveAction::SendAgain);
    old.preview_token = std::string(32, '0');
    const auto bad = stale.service.resolve(stale.actor, old);
    REQUIRE_FALSE(bad.has_value());
    CHECK(bad.error().error == Err::PreviewStale);
    CHECK(stale.events == Events{"audit:attempted", "read:dropped", "read:variables",
                                 "read:connection", "audit:denied"});
    CHECK(stale.rows.back().detail.find("reason=preview_stale") != std::string::npos);
    CHECK(stale.backend.changes == 0);
    CHECK(stale.backend.head.state == S::NeedsResolution);
    CHECK(stale.counter("send_again", "refused") == "1");

    // The token of the current generation is not the token of the next one.
    Harness current;
    auto same = current.command(ResolveAction::SendAgain);
    same.preview_token = current.token(0);
    CHECK(error_of(current.service.resolve(current.actor, same)) == Err::PreviewStale);

    // Without a token nothing is read and nothing is checked.
    Harness plain;
    REQUIRE(
        plain.service.resolve(plain.actor, plain.command(ResolveAction::SendAgain)).has_value());
    CHECK(plain.events == Events{"audit:attempted", "change:send_again", "audit:success"});
}

TEST_CASE("resolution service: send_again with a token of a request whose payload was dropped is "
          "payload_expired",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    auto command = h.command(ResolveAction::SendAgain);
    command.preview_token = h.token();
    h.backend.dropped = true;
    CHECK(error_of(h.service.resolve(h.actor, command)) == Err::PayloadExpired);
    CHECK(h.rows.back().result == "denied");
    CHECK(h.backend.changes == 0);
}

TEST_CASE("resolution service: send_again with a token the sender would refuse is not_replayable",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    auto command = h.command(ResolveAction::SendAgain);
    command.preview_token = h.token();
    h.backend.conn.reset();
    const auto r = h.service.resolve(h.actor, command);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::NotReplayable);
    REQUIRE(r.error().refusal.has_value());
    CHECK(*r.error().refusal == PreviewRefusal::ConnectionRemoved);
    REQUIRE(h.rows.size() == 2);
    CHECK(h.rows[1].result == "denied");
    CHECK(h.backend.changes == 0);
}

TEST_CASE("resolution service: send_again with a token of a request in another state or attempt "
          "is refused as without a token",
          "[outbound_resolution][outbound_replay]") {
    Harness mismatch;
    mismatch.backend.head.attempt_no = 3;
    auto command = mismatch.command(ResolveAction::SendAgain);
    command.preview_token = std::string(32, '0');
    CHECK(error_of(mismatch.service.resolve(mismatch.actor, command)) == Err::AttemptMismatch);
    CHECK(mismatch.rows.back().result == "denied");
    // The refusal comes from the first read, before any change is made.
    CHECK(mismatch.backend.changes == 0);
    CHECK(mismatch.events == Events{"audit:attempted", "audit:denied"});

    Harness wrong;
    wrong.make_dead();
    auto again = wrong.command(ResolveAction::SendAgain);
    again.preview_token = std::string(32, '0');
    CHECK(error_of(wrong.service.resolve(wrong.actor, again)) == Err::WrongState);
    CHECK(wrong.backend.changes == 0);

    // The first read is a request being sent; the sender settles that attempt to needs_resolution
    // before the change. The token was never checked against it, so the send is refused from the
    // first read, whatever the request is by then.
    Harness sending;
    sending.backend.head.state = S::Sending;
    sending.backend.head.outcome_reason.reset();
    sending.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::NeedsResolution;
        b.head.outcome_reason = std::string{reason::kClaimLostAfterIntent};
    };
    auto sent = sending.command(ResolveAction::SendAgain);
    sent.preview_token = std::string(32, '0');
    const auto lost = sending.service.resolve(sending.actor, sent);
    REQUIRE_FALSE(lost.has_value());
    CHECK(lost.error().error == Err::WrongState);
    REQUIRE(lost.error().current_state.has_value());
    CHECK(*lost.error().current_state == S::Sending);
    CHECK(sending.backend.changes == 0);
    CHECK(sending.backend.head.state == S::NeedsResolution);
    CHECK(sending.events == Events{"audit:attempted", "audit:denied"});
    CHECK(sending.rows.back().result == "denied");
    CHECK(sending.rows.back().detail.find("reason=wrong_state") != std::string::npos);
}

TEST_CASE("resolution service: a preview token is refused on any other action and when badly "
          "shaped",
          "[outbound_resolution][outbound_replay]") {
    Harness h;
    for (const auto action : {ResolveAction::Delivered, ResolveAction::Abandon}) {
        auto command = h.command(action);
        command.preview_token = h.token();
        CHECK(error_of(h.service.resolve(h.actor, command)) == Err::BadRequest);
    }
    for (const std::string& token :
         {std::string{}, std::string(31, 'a'), std::string(32, 'A'), std::string(32, 'z')}) {
        auto command = h.command(ResolveAction::SendAgain);
        command.preview_token = token;
        CHECK(error_of(h.service.resolve(h.actor, command)) == Err::BadRequest);
    }
    CHECK(h.events.empty());
    CHECK(h.backend.changes == 0);
}

// --- names and metrics
// ------------------------------------------------------------------------------

TEST_CASE("resolution service: the replay error names are fixed and the metric labels are "
          "pre-seeded",
          "[outbound_resolution][outbound_replay]") {
    CHECK(resolution_error_name(Err::PayloadExpired) == "payload_expired");
    CHECK(resolution_error_name(Err::PreviewStale) == "preview_stale");
    CHECK(resolution_error_name(Err::NotReplayable) == "not_replayable");
    CHECK(resolution_error_name(Err::QueueFull) == "queue_full");
    CHECK(resolution_error_name(Err::EffectUnknown) == "effect_unknown");
    CHECK(retry_after_seconds(Err::PayloadExpired) == 0);
    CHECK(retry_after_seconds(Err::PreviewStale) == 0);
    CHECK(retry_after_seconds(Err::NotReplayable) == 0);
    CHECK(retry_after_seconds(Err::EffectUnknown) == 0);

    Harness h; // nothing has run yet
    const auto rendered = h.metrics.serialize();
    for (const auto* action : {"replay", "preview"}) {
        for (const auto* result : {"applied", "repeat", "refused", "failed"}) {
            const std::string series =
                std::string{"action=\""} + action + "\",result=\"" + result + "\"";
            CHECK(rendered.find(series) != std::string::npos);
        }
    }
    CHECK(rendered.find(std::string{"action=\""} + std::string{kReplayAuditAction} + "\"") !=
          std::string::npos);
}

TEST_CASE("resolution service: a cancel that finds the sender's row owed after the first read "
          "stores that row, then cancels",
          "[outbound_resolution][outbound_ordering]") {
    Harness h;
    h.backend.keyed = true;
    // The first read shows a request that is being sent and owes nothing. Before the change the
    // sender settles it as dead, which leaves its own row owed.
    h.backend.head.state = S::Sending;
    h.backend.head.outcome_reason.reset();
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::Dead;
        b.head.outcome_reason = std::string{reason::kRejectedByVendor};
        b.head.audit_owed = true;
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    CHECK_FALSE(r->repeat);
    // The first cancel matched nothing; the owed row is stored and its flag cleared; the second
    // cancel applies. The `attempted` row is written once, at the start.
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "read:record",
                                               "audit:recorded", "mark", "change:cancel",
                                               "audit:success"});
    REQUIRE(h.rows.size() == 3);
    CHECK(h.rows[0].action == kCancelAuditAction);
    CHECK(h.rows[0].result == "attempted");
    // The owed row is the sender's, built from the state and reason the attempt ended with, not
    // the operator's reason.
    CHECK(h.rows[1].action == "outbound.request.outcome");
    CHECK(h.rows[1].detail.find("state=dead") != std::string::npos);
    CHECK(h.rows[1].detail.find("reason=rejected_by_vendor") != std::string::npos);
    CHECK(h.rows[2].action == kCancelAuditAction);
    CHECK(h.rows[2].result == "success");
    // The attempted row keeps what the first read saw; the outcome row says the change was made
    // from the dead request read afterwards.
    CHECK(h.rows[0].detail.find("from=sending") != std::string::npos);
    CHECK(h.rows[0].detail.find("changed_from") == std::string::npos);
    CHECK(h.rows[2].detail.find("from=sending") != std::string::npos);
    CHECK(h.rows[2].detail.find("changed_from=dead") != std::string::npos);
    CHECK(h.rows[2].detail.find("changed_attempt_no=2") != std::string::npos);
    REQUIRE(h.backend.cancels.size() == 2);
    CHECK(h.backend.cancels[1] == std::make_pair(S::Dead, std::int32_t{2}));
    REQUIRE(h.backend.marked.size() == 1);
    CHECK_FALSE(h.backend.head.audit_owed);
    CHECK(h.backend.head.state == S::Cancelled);
    CHECK(h.counter("cancel", "applied") == "1");
}

TEST_CASE("resolution service: a cancel whose owed row cannot be stored changes nothing",
          "[outbound_resolution][outbound_ordering]") {
    const auto make = [](Harness& h) {
        h.backend.keyed = true;
        h.backend.head.state = S::Sending;
        h.backend.head.outcome_reason.reset();
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.state = S::Dead;
            b.head.outcome_reason = std::string{reason::kRejectedByVendor};
            b.head.audit_owed = true;
        };
    };
    {
        Harness h;
        make(h);
        h.outcome_rows_refused = true;
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        CHECK(error_of(r) == Err::Unavailable);
        // The request is as the sender left it: still dead, still owing its row.
        CHECK(h.backend.head.state == S::Dead);
        CHECK(h.backend.head.audit_owed);
        CHECK(h.backend.head.outcome_reason == std::string{reason::kRejectedByVendor});
        CHECK(h.backend.marked.empty());
        CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel",
                                                   "read:record", "audit:recorded",
                                                   "audit:failure"});
        CHECK(h.counter("cancel", "failed") == "1");
        CHECK(h.counter("cancel", "applied") == "0");
    }
    {
        // The row is stored but its flag cannot be cleared.
        Harness h;
        make(h);
        h.backend.mark_error = RequestError::DbError;
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        CHECK(error_of(r) == Err::Unavailable);
        CHECK(h.backend.head.state == S::Dead);
        CHECK(h.backend.head.audit_owed);
        CHECK(h.counter("cancel", "failed") == "1");
    }
}

TEST_CASE("resolution service: a cancel that misses twice is refused from a fresh read, after "
          "two changes and one owed row at most",
          "[outbound_resolution]") {
    Harness h;
    h.backend.keyed = true;
    // The request is dead and owes its row. To force a second miss, the fake backend makes it owe
    // a row again when the flag is cleared (the sender settled it again); no real action does that
    // to a dead request, so the case checks the bound alone: a second miss is not retried, and the
    // refusal is read from the request as it is after that miss. Without the bound the service
    // would store the row again and change a third time.
    h.backend.head.state = S::Sending;
    h.backend.head.outcome_reason.reset();
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::Dead;
        b.head.outcome_reason = std::string{reason::kRejectedByVendor};
        b.head.audit_owed = true;
        b.after_mark = [](FakeBackend& again) {
            again.head.audit_owed = true;
        };
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    CHECK(h.backend.changes == 2);
    CHECK(h.backend.marked.size() == 1);
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "read:record",
                                               "audit:recorded", "mark", "change:cancel",
                                               "audit:denied"});
    CHECK(h.counter("cancel", "refused") == "1");
}

TEST_CASE(
    "resolution service: a cancel of a request the sender moved from sending to retry_wait is "
    "made again and applies",
    "[outbound_resolution][outbound_replay]") {
    Harness h;
    h.backend.head.state = S::Sending;
    h.backend.head.outcome_reason.reset();
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::RetryWait;
        b.head.outcome_reason = std::string{"upstream_unavailable"};
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE(r.has_value());
    CHECK(r->state == S::Cancelled);
    REQUIRE(h.backend.cancels.size() == 2);
    CHECK(h.backend.cancels[1] == std::make_pair(S::RetryWait, std::int32_t{2}));
    CHECK(h.rows.back().detail.find("changed_from=retry_wait") != std::string::npos);
}

TEST_CASE("resolution service: a cancel of a request replayed or sent again since the read is "
          "refused after one change",
          "[outbound_resolution][outbound_replay][outbound_ordering]") {
    // Read as pending (attempt 2, generation 1); the sender sends it, it dies, another operator
    // replays it: pending again, a higher attempt and generation. The request is not the one this
    // operator read, whatever its state now.
    Harness h;
    h.backend.head.state = S::Pending;
    h.backend.head.outcome_reason.reset();
    h.backend.keyed = true;
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::Pending;
        b.head.attempt_no = 3;
        b.head.generation = 2;
        b.head.outcome_reason = std::string{reason::kOperatorReplayed};
    };
    const auto r = h.service.cancel(h.actor, kId, std::nullopt);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::WrongState);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Pending);
    CHECK(h.backend.cancels.size() == 1);
    CHECK(h.backend.head.state == S::Pending);
    CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel", "audit:denied"});
}

TEST_CASE("resolution service: every kind of action stores the owed row of a request the sender "
          "left owing it after the first read, then makes the change",
          "[outbound_resolution]") {
    for (const auto action :
         {ResolveAction::Delivered, ResolveAction::SendAgain, ResolveAction::Abandon}) {
        Harness h;
        // The first read shows a request that owes nothing; before the change the sender's claim
        // was lost and the request owes its row, which the store's change does not match.
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.audit_owed = true;
        };
        const auto r = h.service.resolve(h.actor, h.command(action));
        REQUIRE(r.has_value());
        const std::string change =
            std::string{"change:"} + std::string{resolve_action_name(action)};
        CHECK(h.events == std::vector<std::string>{"audit:attempted", change, "read:record",
                                                   "audit:recorded", "mark", change,
                                                   "audit:success"});
        REQUIRE(h.rows.size() == 3);
        // The owed row carries the sender's state and reason, not the operator's.
        CHECK(h.rows[1].action == "outbound.request.outcome");
        CHECK(h.rows[1].detail.find("state=needs_resolution") != std::string::npos);
        CHECK(h.rows[1].detail.find("reason=claim_lost_after_intent") != std::string::npos);
        CHECK(h.rows[1].detail.find("attempt=2") != std::string::npos);
        CHECK(h.backend.changes == 2);
        REQUIRE(h.backend.marked.size() == 1);
        CHECK_FALSE(h.backend.head.audit_owed);
    }
}

TEST_CASE("resolution service: every kind of action is tried again when the flag was set and "
          "cleared between the change and the fresh read",
          "[outbound_resolution]") {
    // The sender's own row was stored in the window: the fresh read shows no owed row and a
    // request the action still takes, so no refusal is written and no owed row is stored here.
    for (const auto action :
         {ResolveAction::Delivered, ResolveAction::SendAgain, ResolveAction::Abandon}) {
        Harness h;
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.audit_owed = true;
        };
        h.backend.after_miss = [](FakeBackend& b) {
            b.head.audit_owed = false;
        };
        const auto r = h.service.resolve(h.actor, h.command(action));
        REQUIRE(r.has_value());
        const std::string change =
            std::string{"change:"} + std::string{resolve_action_name(action)};
        CHECK(h.events ==
              std::vector<std::string>{"audit:attempted", change, change, "audit:success"});
        CHECK(h.backend.changes == 2);
        CHECK(h.backend.marked.empty());
        for (const auto& row : h.rows)
            CHECK(row.result != "denied");
    }
    for (const auto state : {S::Pending, S::RetryWait, S::Dead}) {
        Harness h;
        h.backend.keyed = true;
        h.backend.head.state = state;
        h.backend.head.outcome_reason = std::string{"upstream_unavailable"};
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.audit_owed = true;
        };
        h.backend.after_miss = [](FakeBackend& b) {
            b.head.audit_owed = false;
        };
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        REQUIRE(r.has_value());
        CHECK(r->state == S::Cancelled);
        CHECK(h.events == std::vector<std::string>{"audit:attempted", "change:cancel",
                                                   "change:cancel", "audit:success"});
        CHECK(h.backend.changes == 2);
        for (const auto& row : h.rows)
            CHECK(row.result != "denied");
    }
}

TEST_CASE("resolution service: a miss on a request that is not owed and no longer matches the "
          "action is refused from the fresh read, with one change",
          "[outbound_resolution][outbound_replay]") {
    // The attempt number moved on: the fresh read shows a request the action does not take.
    Harness mismatch;
    mismatch.backend.after_first_read = [](FakeBackend& b) {
        b.head.attempt_no = 3;
    };
    const auto r =
        mismatch.service.resolve(mismatch.actor, mismatch.command(ResolveAction::Abandon));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::AttemptMismatch);
    CHECK(mismatch.backend.changes == 1);
    CHECK(mismatch.events ==
          std::vector<std::string>{"audit:attempted", "change:abandon", "audit:denied"});

    // A cancel of a request that has ended.
    Harness ended;
    ended.backend.head.state = S::RetryWait;
    ended.backend.after_first_read = [](FakeBackend& b) {
        b.head.state = S::Expired;
    };
    CHECK(error_of(ended.service.cancel(ended.actor, kId, std::nullopt)) == Err::WrongState);
    CHECK(ended.backend.changes == 1);
}

TEST_CASE("resolution service: a request that is being sent is in_flight for a cancel, with no "
          "owed row and no 503",
          "[outbound_resolution]") {
    // The first read shows a request that is being sent and still carries an earlier attempt's
    // flag. No owed row is built: the change matches nothing, and the service's own check of the
    // fresh read's state refuses before it reads the whole request or reaches the row builder
    // (the events show no record read).
    {
        Harness h;
        h.backend.head.state = S::Sending;
        h.backend.head.audit_owed = true;
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::InFlight);
        REQUIRE(r.error().current_state.has_value());
        CHECK(*r.error().current_state == S::Sending);
        CHECK(h.events ==
              std::vector<std::string>{"audit:attempted", "change:cancel", "audit:denied"});
        CHECK(h.backend.head.audit_owed);
        CHECK(h.backend.marked.empty());
        CHECK(h.counter("cancel", "refused") == "1");
        CHECK(h.counter("cancel", "failed") == "0");
    }
    // The fresh read after the miss shows it.
    {
        Harness h;
        h.backend.head.state = S::RetryWait;
        h.backend.head.outcome_reason = std::string{"upstream_unavailable"};
        h.backend.after_first_read = [](FakeBackend& b) {
            b.head.state = S::Sending;
            b.head.audit_owed = true;
        };
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::InFlight);
        CHECK(h.events ==
              std::vector<std::string>{"audit:attempted", "change:cancel", "audit:denied"});
        CHECK(h.backend.changes == 1);
        CHECK(h.backend.marked.empty());
    }
    // The read of the whole request, in front of the owed row, shows it.
    {
        Harness h;
        h.backend.head.state = S::RetryWait;
        h.backend.head.outcome_reason = std::string{"upstream_unavailable"};
        h.backend.head.audit_owed = true;
        h.backend.before_record = [](FakeBackend& b) {
            b.head.state = S::Sending;
        };
        const auto r = h.service.cancel(h.actor, kId, std::nullopt);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::InFlight);
        CHECK(h.events ==
              std::vector<std::string>{"audit:attempted", "read:record", "audit:denied"});
        CHECK(h.backend.changes == 0);
        CHECK(h.counter("cancel", "failed") == "0");
    }
    // A resolve of a request that is being sent is WrongState, by the same routes.
    {
        Harness h;
        h.backend.head.state = S::Sending;
        h.backend.head.audit_owed = true;
        const auto r = h.service.resolve(h.actor, h.command(ResolveAction::Abandon));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().error == Err::WrongState);
        CHECK(h.events ==
              std::vector<std::string>{"audit:attempted", "change:abandon", "audit:denied"});
    }
}

// --- the open check -----------------------------------------------------------------------------

TEST_CASE("resolution service: send_again of a request whose check is open is check_open, before "
          "anything is written",
          "[outbound_resolution][outbound_probe]") {
    Harness h;
    h.backend.head.check_open = true;
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::SendAgain));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::CheckOpen);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::NeedsResolution);
    CHECK(h.events.empty());
    CHECK(h.rows.empty());
    CHECK(h.backend.changes == 0);
    CHECK(h.counter("send_again", "refused") == "1");
    CHECK(h.counter("send_again", "failed") == "0");
}

TEST_CASE("resolution service: send_again of a request whose check found more than one row is "
          "duplicate_found, for good",
          "[outbound_resolution][outbound_probe]") {
    Harness h;
    h.backend.head.duplicate_found = true; // the check ended: check_open is false
    h.backend.head.outcome_reason = std::string{reason::kProbeFoundMany};
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::SendAgain));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::DuplicateFound);
    CHECK(h.events.empty());
    CHECK(h.backend.changes == 0);

    // With a token too, and with the duplicate risk confirmed: still refused before any row.
    auto command = h.command(ResolveAction::SendAgain);
    command.preview_token = h.token();
    CHECK(error_of(h.service.resolve(h.actor, command)) == Err::DuplicateFound);
    CHECK(h.events.empty());

    // Both set (a record that was read between two statements): the end of the check wins.
    h.backend.head.check_open = true;
    CHECK(error_of(h.service.resolve(h.actor, h.command(ResolveAction::SendAgain))) ==
          Err::DuplicateFound);
    CHECK(h.counter("send_again", "refused") == "3");
}

TEST_CASE("resolution service: an open check is refused whatever attempt number the caller saw",
          "[outbound_resolution][outbound_probe]") {
    Harness h;
    h.backend.head.check_open = true;
    auto command = h.command(ResolveAction::SendAgain);
    command.expected_attempt_no = 1; // the request is at attempt 2
    CHECK(error_of(h.service.resolve(h.actor, command)) == Err::CheckOpen);
    CHECK(h.events.empty());
}

TEST_CASE("resolution service: delivered and abandon are allowed while a check is open and after "
          "it found more than one row",
          "[outbound_resolution][outbound_probe]") {
    for (const auto action : {ResolveAction::Delivered, ResolveAction::Abandon}) {
        for (const bool duplicate : {false, true}) {
            Harness h;
            h.backend.head.check_open = !duplicate;
            h.backend.head.duplicate_found = duplicate;
            const auto r = h.service.resolve(h.actor, h.command(action));
            REQUIRE(r.has_value());
            CHECK(r->state == (action == ResolveAction::Delivered ? S::Delivered : S::Abandoned));
            CHECK(h.backend.changes == 1);
        }
    }
}

TEST_CASE("resolution service: send_again is allowed once the check ended with no row and "
          "nothing was found twice",
          "[outbound_resolution][outbound_probe]") {
    Harness h;
    h.backend.head.outcome_reason = std::string{reason::kProbeFoundNone};
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::SendAgain));
    REQUIRE(r.has_value());
    CHECK(r->state == S::Pending);
    CHECK(r->generation == 2);
}

TEST_CASE("resolution service: a request in another state is refused as wrong_state, check flags "
          "or not",
          "[outbound_resolution][outbound_probe]") {
    // A check in progress is `sending`: the open-check refusal is for needs_resolution only, so an
    // operator is told the request is being sent, as for any other attempt in flight.
    Harness h;
    h.backend.head.state = S::Sending;
    h.backend.head.check_open = true;
    CHECK(error_of(h.service.resolve(h.actor, h.command(ResolveAction::SendAgain))) ==
          Err::WrongState);
}

TEST_CASE("resolution service: a check that opened after the first read is refused from the fresh "
          "read, with the same answer",
          "[outbound_resolution][outbound_probe]") {
    Harness h;
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.check_open = true;
    };
    const auto r = h.service.resolve(h.actor, h.command(ResolveAction::SendAgain));
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::CheckOpen);
    // The store's guard was asked once (and did not match); the service did not try again.
    CHECK(h.events ==
          std::vector<std::string>{"audit:attempted", "change:send_again", "audit:denied"});
    CHECK(h.backend.changes == 1);
    CHECK(h.backend.head.state == S::NeedsResolution);
    CHECK(h.counter("send_again", "refused") == "1");

    // The same for a duplicate found since the first read.
    Harness d;
    d.backend.after_first_read = [](FakeBackend& b) {
        b.head.duplicate_found = true;
    };
    CHECK(error_of(d.service.resolve(d.actor, d.command(ResolveAction::SendAgain))) ==
          Err::DuplicateFound);
    CHECK(d.backend.changes == 1);
}

TEST_CASE("resolution service: a delivered request that a duplicate look flagged is wrong_state for "
          "a send again and a replay",
          "[outbound_resolution][outbound_duplicate]") {
    Harness h;
    h.backend.head.state = S::Delivered;
    h.backend.head.duplicate_found = true;
    CHECK(error_of(h.service.resolve(h.actor, h.command(ResolveAction::SendAgain))) ==
          Err::WrongState);
    CHECK(error_of(h.service.replay(h.actor, h.replay_command())) == Err::WrongState);
    CHECK(h.backend.head.state == S::Delivered);
}

TEST_CASE("resolution service: a preview of a request whose check is open or found more than one "
          "row is refused",
          "[outbound_resolution][outbound_probe]") {
    {
        Harness h;
        h.backend.head.check_open = true;
        const auto p = h.service.preview(h.actor, kId, kOwnScope);
        REQUIRE_FALSE(p.has_value());
        CHECK(error_of_preview(p) == Err::CheckOpen);
        REQUIRE(p.error().current_state.has_value());
        CHECK(*p.error().current_state == S::NeedsResolution);
        // No payload, variable or connection was read for it, and no row was written.
        CHECK(h.events.empty());
        CHECK(h.rows.empty());
        CHECK(h.counter("preview", "refused") == "1");
    }
    {
        Harness h;
        h.backend.head.duplicate_found = true;
        CHECK(error_of_preview(h.service.preview(h.actor, kId, kOwnScope)) == Err::DuplicateFound);
        CHECK(h.events.empty());
    }
    {
        // After a check that found nothing the preview works.
        Harness h;
        h.backend.head.outcome_reason = std::string{reason::kProbeFoundNone};
        CHECK(h.service.preview(h.actor, kId, kOwnScope).has_value());
    }
    {
        // A `dead` request carries no such refusal.
        Harness h;
        h.make_dead();
        h.backend.head.check_open = true;
        CHECK(h.service.preview(h.actor, kId, kOwnScope).has_value());
    }
    {
        // A request that cannot be read is not_found or unavailable.
        Harness h;
        h.backend.head_error = RequestError::NotFound;
        CHECK(error_of_preview(h.service.preview(h.actor, kId, kOwnScope)) == Err::NotFound);
        h.backend.head_error = RequestError::Unavailable;
        CHECK(error_of_preview(h.service.preview(h.actor, kId, kOwnScope)) == Err::Unavailable);
    }
}

TEST_CASE("resolution service: replay and preview of a dead request whose check found more than "
          "one row are duplicate_found, before anything is written",
          "[outbound_resolution][outbound_replay][outbound_probe]") {
    // Control: the same dead request without the finding is previewed and replayed.
    {
        Harness h;
        h.make_dead();
        CHECK(h.service.preview(h.actor, kId, kOwnScope).has_value());
        CHECK(h.service.replay(h.actor, h.replay_command()).has_value());
    }
    Harness h;
    h.make_dead();
    h.backend.head.duplicate_found = true;
    const auto command = h.replay_command();
    h.events.clear();
    const auto r = h.service.replay(h.actor, command);
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::DuplicateFound);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    CHECK(h.events.empty());
    CHECK(h.rows.empty());
    CHECK(h.backend.changes == 0);
    CHECK(h.counter("replay", "refused") == "1");
    CHECK(h.counter("replay", "failed") == "0");

    const auto p = h.service.preview(h.actor, kId, kOwnScope);
    REQUIRE_FALSE(p.has_value());
    CHECK(error_of_preview(p) == Err::DuplicateFound);
    CHECK(h.events.empty());
    CHECK(h.rows.empty());
    CHECK(h.counter("preview", "refused") == "1");
    // The request stays as it was.
    CHECK(h.backend.head.state == S::Dead);
    CHECK(h.backend.head.generation == 1);
}

TEST_CASE("resolution service: a finding of more than one row that arrives between the first and "
          "the second read refuses the replay from the fresh read",
          "[outbound_resolution][outbound_replay][outbound_probe]") {
    Harness h;
    h.make_dead();
    h.backend.after_first_read = [](FakeBackend& b) {
        b.head.duplicate_found = true;
    };
    const auto r = h.service.replay(h.actor, h.replay_command());
    REQUIRE_FALSE(r.has_value());
    CHECK(r.error().error == Err::DuplicateFound);
    REQUIRE(r.error().current_state.has_value());
    CHECK(*r.error().current_state == S::Dead);
    // The store's guard was asked once and matched nothing; the service did not try again.
    CHECK(h.backend.changes == 1);
    REQUIRE_FALSE(h.events.empty());
    CHECK(h.events.back() == "audit:denied");
    REQUIRE_FALSE(h.rows.empty());
    CHECK(h.rows.back().result == "denied");
    CHECK(h.rows.back().detail.find("reason=duplicate_found") != std::string::npos);
    CHECK(h.backend.head.state == S::Dead);
    CHECK(h.counter("replay", "refused") == "1");
}

TEST_CASE("resolution service: a replay already applied answers as a repeat even when a check "
          "found more than one row since",
          "[outbound_resolution][outbound_replay][outbound_probe]") {
    Harness h;
    h.make_dead();
    const auto command = h.replay_command();
    REQUIRE(h.service.replay(h.actor, command).has_value());
    h.backend.head.duplicate_found = true; // the late finding arrives after the replay
    const auto again = h.service.replay(h.actor, command);
    REQUIRE(again.has_value());
    CHECK(again->repeat);
    CHECK(again->state == S::Pending);
}

TEST_CASE("resolution service: the two check refusals have fixed names, messages and no retry "
          "hint",
          "[outbound_resolution][outbound_probe]") {
    CHECK(resolution_error_name(Err::CheckOpen) == "check_open");
    CHECK(resolution_error_name(Err::DuplicateFound) == "duplicate_found");
    CHECK(retry_after_seconds(Err::CheckOpen) == 0);
    CHECK(retry_after_seconds(Err::DuplicateFound) == 0);
    CHECK(resolution_error_message(Err::DuplicateFound) ==
          "the check found more than one row, so the request cannot be sent again");
    CHECK_FALSE(resolution_error_message(Err::CheckOpen).empty());
}
