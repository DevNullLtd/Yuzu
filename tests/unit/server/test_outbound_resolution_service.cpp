/**
 * test_outbound_resolution_service.cpp -- PR 1.9 (outbound REST engine): the operator resolution
 * service (outbound_resolution_service.hpp) over a fake backend and a fake audit sink. No
 * Postgres. The store's own guards are tested in test_outbound_request_store_resolution.cpp.
 */
#include "outbound_resolution_service.hpp"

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
using Err = ResolutionError;
using S = RequestState;

namespace {

constexpr const char* kId = "11111111-2222-3333-4444-555555555555";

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
    std::int32_t last_attempt = -1;
    std::string last_ref;
    std::chrono::seconds last_ttl{0};
    std::optional<RequestError> mark_error;
    std::vector<std::pair<std::string, std::int32_t>> marked;
    /// The request carries an ordering key (the store's cancel then also accepts a dead request).
    bool keyed = false;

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
    Result<RequestHead> head_of(std::string_view) const override {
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
    Result<RequestRecord> record_of(std::string_view id) const override {
        log("read:record");
        if (before_record)
            before_record(*const_cast<FakeBackend*>(this));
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
        return r;
    }
    Result<bool> mark_audit_written(std::string_view id, std::int32_t attempt) override {
        log("mark");
        if (mark_error)
            return std::unexpected(*mark_error);
        marked.emplace_back(std::string{id}, attempt);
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
    Result<TransitionOutcome> cancel(std::string_view) override {
        // As the store's guarded statement: a request that still owes the sender's row is not
        // matched in any state.
        return finish("cancel",
                      !head.audit_owed && (head.state == S::Pending || head.state == S::RetryWait ||
                                           (head.state == S::Dead && keyed)),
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
        return finish("send_again", resolvable(attempt), S::Pending, reason::kOperatorResend, true);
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
          "[outbound_resolution]") {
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

    for (const auto state : {S::Delivered, S::Dead, S::Expired, S::Abandoned, S::NeedsResolution}) {
        Harness other;
        other.backend.head.state = state;
        CHECK(error_of(other.service.cancel(other.actor, kId, std::nullopt)) == Err::WrongState);
    }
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
        CHECK(retry_after_seconds(error) == (error == Err::Unavailable ? 5U : 0U));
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
        CHECK_FALSE(h.backend.head.audit_owed);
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
          "[outbound_resolution]") {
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
