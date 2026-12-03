/**
 * test_execution_cancel_rerun_twins.cpp - #2146 batch B: the shared admit -> audit -> effect ->
 * audit sequence (execution_mutation.hpp) behind POST /api/v1/executions/{id}/cancel and
 * .../rerun, and the two REST v1 routes themselves.
 *
 * NO POSTGRES. `ExecutionMutationPorts` is the seam: the sequence and both routes run against a
 * fake store, so every case below runs in every environment instead of skipping without a DSN.
 * The ports bound to a real `ExecutionTracker` (`make_tracker_mutation_ports`) are a thin
 * adapter over `get_execution_checked` / `get_agent_statuses_checked` / `mark_cancelled_checked`
 * / `create_rerun_checked`; the adapter itself is tested against a real tracker (PG, plus an
 * unreachable-pool "closed" tracker) in test_execution_tracker.cpp.
 *
 * The MCP twins (cancel_execution, record_execution_rerun) are exercised in test_mcp_server.cpp,
 * where the McpTestServer fixture lives; they use the same fake ports.
 */

#include "execution_mutation.hpp"
#include "rest_api_v1.hpp"
#include "test_route_sink.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth.hpp>

#include <catch2/catch_test_macros.hpp>

#include <nlohmann/json.hpp>

#include <regex>
#include <stdexcept>
#include <string>
#include <tuple>
#include <vector>

using namespace yuzu::server;

namespace {

using Outcome = ExecutionTracker::MarkCancelledOutcome;

struct AuditRow {
    std::string action, result, target, detail;
    bool operator==(const AuditRow&) const = default;
};

/// A fake execution store plus a recorder of everything the sequence did, in order.
struct FakeStore {
    std::optional<Execution> exec;             // nullopt = no such execution
    std::vector<AgentExecStatus> statuses;     // the COMPLETE cohort rows
    bool degrade_exec{false};
    bool degrade_statuses{false};
    /// 0 = the effect returns normally, 1 = it throws std::runtime_error, 2 = it throws a
    /// non-std type. The effect call is counted BEFORE it throws.
    int effect_throws{0};
    Outcome cancel_outcome{Outcome::kCancelled};
    std::expected<std::string, ExecutionTracker::RerunError> rerun_result{std::string("rerun-new-1")};

    int exec_reads{0}, status_reads{0}, cancel_calls{0}, rerun_calls{0};
    std::string effect_user;
    bool effect_failed_only{false};
    std::vector<std::string> events; // "read", "effect:cancel", "effect:rerun", "audit:<result>"

    void throw_if_armed() const {
        if (effect_throws == 1)
            throw std::runtime_error("effect blew up: PQerror secret internals");
        if (effect_throws == 2)
            throw 42; // NOLINT: a non-std throw is the point
    }

    ExecutionMutationPorts ports() {
        ExecutionMutationPorts p;
        p.get_execution = [this](const std::string&)
            -> std::expected<std::optional<Execution>, std::string> {
            ++exec_reads;
            events.emplace_back("read");
            if (degrade_exec)
                return std::unexpected("degraded");
            return exec;
        };
        p.get_statuses = [this](const std::string&) -> std::optional<std::vector<AgentExecStatus>> {
            ++status_reads;
            events.emplace_back("read");
            if (degrade_statuses)
                return std::nullopt;
            return statuses;
        };
        p.mark_cancelled = [this](const std::string&, const std::string& user) {
            ++cancel_calls;
            effect_user = user;
            events.emplace_back("effect:cancel");
            throw_if_armed();
            return cancel_outcome;
        };
        p.create_rerun = [this](const std::string&, const std::string& user, bool failed_only)
            -> std::expected<std::string, ExecutionTracker::RerunError> {
            ++rerun_calls;
            effect_user = user;
            effect_failed_only = failed_only;
            events.emplace_back("effect:rerun");
            throw_if_armed();
            return rerun_result;
        };
        return p;
    }
    int effects() const { return cancel_calls + rerun_calls; }
};

Execution make_exec(const std::string& by, int targeted) {
    Execution e;
    e.id = "exec-1";
    e.dispatched_by = by;
    e.agents_targeted = targeted;
    e.status = "running";
    return e;
}

AgentExecStatus st(const std::string& agent) {
    AgentExecStatus a;
    a.agent_id = agent;
    a.status = "running";
    return a;
}

/// Audit recorder wired into the sequence. `fail_result` makes rows with that result report
/// "not persisted"; `throw_result` makes them throw.
struct AuditRecorder {
    FakeStore* store{nullptr};
    std::vector<AuditRow> rows;
    std::string fail_result, throw_result;

    ExecutionMutationAuditFn fn() {
        return [this](const std::string& action, const std::string& result,
                      const std::string& target, const std::string& detail) {
            rows.push_back({action, result, target, detail});
            if (store)
                store->events.push_back("audit:" + result);
            if (!throw_result.empty() && result == throw_result)
                throw std::runtime_error("audit sink blew up");
            return result != fail_result;
        };
    }
};

/// Records every event the sequence publishes, and where it fell relative to the audit rows.
struct EmitRecorder {
    struct Ev {
        std::string type;
        nlohmann::json attrs, payload;
    };
    FakeStore* store{nullptr};
    std::vector<Ev> events;
    bool throws{false};

    EventEmitHook hook() {
        return [this](std::string_view type, const nlohmann::json& attrs,
                      const nlohmann::json& payload) {
            events.push_back({std::string(type), attrs, payload});
            if (store)
                store->events.push_back("emit:" + std::string(type));
            if (throws)
                throw std::runtime_error("analytics sink blew up");
        };
    }
};

ExecutionMutationRequest req(ExecutionMutation what, const std::string& user,
                             authz::VisibleSet scope = std::nullopt) {
    ExecutionMutationRequest r;
    r.what = what;
    r.execution_id = "exec-1";
    r.username = user;
    // The surfaces set the OWNERSHIP key from the session (#5557); this helper models an ordinary
    // non-service session, whose key is its own username.
    yuzu::server::auth::Session session;
    session.username = user;
    r.owner = execution_owner_key(session);
    r.scope = std::move(scope);
    r.audit_context = "surface=test";
    return r;
}

authz::VisibleSet scope_of(std::initializer_list<const char*> agents) {
    std::unordered_set<std::string> s;
    for (auto* a : agents)
        s.emplace(a);
    return authz::VisibleSet{std::move(s)};
}

using S = ExecutionMutationStatus;

} // namespace

// ── the sequence ────────────────────────────────────────────────────────────

TEST_CASE("execution mutation: unconfined cancel writes attempted BEFORE the effect, then success",
          "[execution][mutation][2146]") {
    FakeStore fs;
    fs.exec = make_exec("alice", 1);
    AuditRecorder audit{&fs};
    const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                              audit.fn());
    CHECK(out.status == S::kDone);
    CHECK(out.audit_persisted);
    REQUIRE(audit.rows.size() == 2);
    CHECK(audit.rows[0].action == "execution.cancel");
    CHECK(audit.rows[0].result == "attempted");
    CHECK(audit.rows[1].result == "success");
    CHECK(fs.effect_user == "bob");
    // The order is the contract: the evidence precedes the effect.
    const auto attempted = std::ranges::find(fs.events, "audit:attempted");
    const auto effect = std::ranges::find(fs.events, "effect:cancel");
    REQUIRE(attempted != fs.events.end());
    REQUIRE(effect != fs.events.end());
    CHECK(attempted < effect);
}

TEST_CASE("execution mutation: an empty principal is refused with no read, no audit, no effect",
          "[execution][mutation][security][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        for (const bool confined : {false, true}) {
            FakeStore fs;
            fs.exec = make_exec("", 1); // an empty dispatched_by must not match an empty user
            AuditRecorder audit{&fs};
            const auto out = apply_execution_mutation(
                fs.ports(), req(what, "", confined ? scope_of({"a"}) : std::nullopt), audit.fn());
            CHECK(out.status == S::kNoPrincipal);
            CHECK(fs.exec_reads == 0);
            CHECK(fs.status_reads == 0);
            CHECK(fs.effects() == 0);
            CHECK(audit.rows.empty());
        }
    }
}

TEST_CASE("execution mutation: the attempted row not persisting means NO effect (both mutations)",
          "[execution][mutation][security][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        for (const bool throws : {false, true}) {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            AuditRecorder audit{&fs};
            (throws ? audit.throw_result : audit.fail_result) = "attempted";
            const auto out = apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn());
            CHECK(out.status == S::kAuditFailed);
            CHECK(fs.effects() == 0);
        }
    }
}

TEST_CASE("execution mutation: an outcome row that fails AFTER the effect is reported, not undone",
          "[execution][mutation][2146]") {
    FakeStore fs;
    fs.exec = make_exec("alice", 1);
    AuditRecorder audit{&fs};
    audit.fail_result = "success";
    const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                              audit.fn());
    CHECK(out.status == S::kDone);
    CHECK_FALSE(out.audit_persisted);
    CHECK(fs.cancel_calls == 1);
}

TEST_CASE("execution mutation: confined admission needs COMPLETE cohort visibility",
          "[execution][mutation][confinement][security][2146]") {
    SECTION("full cohort visible is admitted") {
        FakeStore fs;
        fs.exec = make_exec("alice", 2);
        fs.statuses = {st("a"), st("b")};
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a", "b", "c"})),
            audit.fn());
        CHECK(out.status == S::kDone);
        CHECK(fs.cancel_calls == 1);
    }
    SECTION("one targeted agent outside the scope denies") {
        FakeStore fs;
        fs.exec = make_exec("alice", 2);
        fs.statuses = {st("a"), st("hidden")};
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a"})), audit.fn());
        CHECK(out.status == S::kNotFound);
        CHECK(fs.effects() == 0);
        REQUIRE(audit.rows.size() == 1);
        CHECK(audit.rows[0].result == "denied");
    }
    SECTION("an incomplete cohort (fewer rows than agents_targeted) denies even if all visible") {
        FakeStore fs;
        fs.exec = make_exec("alice", 3);
        fs.statuses = {st("a"), st("b")};
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob", scope_of({"a", "b"})), audit.fn());
        CHECK(out.status == S::kNotFound);
        CHECK(fs.effects() == 0);
    }
    SECTION("the dispatcher alone is admitted before any agent has reported") {
        FakeStore fs;
        fs.exec = make_exec("bob", 3);
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({})), audit.fn());
        CHECK(out.status == S::kDone);
    }
    SECTION("a non-dispatcher with zero rows is denied") {
        FakeStore fs;
        fs.exec = make_exec("alice", 3);
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a"})), audit.fn());
        CHECK(out.status == S::kNotFound);
    }
    SECTION("dispatcher ownership is NOT a bypass once rows exist") {
        FakeStore fs;
        fs.exec = make_exec("bob", 2);
        fs.statuses = {st("a"), st("hidden")};
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a"})), audit.fn());
        CHECK(out.status == S::kNotFound);
        CHECK(fs.effects() == 0);
    }
}

TEST_CASE("execution mutation: a nonexistent id and a hidden id are indistinguishable to a "
          "confined caller",
          "[execution][mutation][confinement][security][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        FakeStore missing; // no such execution
        FakeStore hidden;  // exists, targets an agent the caller cannot see
        hidden.exec = make_exec("alice", 1);
        hidden.statuses = {st("hidden")};
        AuditRecorder audit_missing{&missing}, audit_hidden{&hidden};
        const auto a = apply_execution_mutation(
            missing.ports(), req(what, "bob", scope_of({"a"})), audit_missing.fn());
        const auto b = apply_execution_mutation(
            hidden.ports(), req(what, "bob", scope_of({"a"})), audit_hidden.fn());
        CHECK(a.status == S::kNotFound);
        CHECK(b.status == S::kNotFound);
        // Same audit rows, field for field.
        CHECK(audit_missing.rows == audit_hidden.rows);
        REQUIRE(audit_missing.rows.size() == 1);
        CHECK(audit_missing.rows[0].result == "denied");
        // Same number of store round trips: the status read is UNCONDITIONAL, not id-conditional.
        CHECK(missing.exec_reads == hidden.exec_reads);
        CHECK(missing.status_reads == hidden.status_reads);
        CHECK(missing.status_reads == 1);
        CHECK(missing.effects() == 0);
        CHECK(hidden.effects() == 0);
    }
}

TEST_CASE("execution mutation: an unconfined caller naming an unknown id gets not-found and no row",
          "[execution][mutation][2146]") {
    FakeStore fs;
    AuditRecorder audit{&fs};
    const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kRerun, "bob"),
                                              audit.fn());
    CHECK(out.status == S::kNotFound);
    CHECK(audit.rows.empty());
    CHECK(fs.effects() == 0);
}

TEST_CASE("execution mutation: a degraded admission read is a retryable fault, never a not-found",
          "[execution][mutation][2146]") {
    SECTION("execution read") {
        FakeStore fs;
        fs.degrade_exec = true;
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a"})), audit.fn());
        CHECK(out.status == S::kStoreDegraded);
        CHECK(audit.rows.empty());
    }
    SECTION("status read, confined") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.degrade_statuses = true;
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob", scope_of({"a"})), audit.fn());
        CHECK(out.status == S::kStoreDegraded);
        CHECK(audit.rows.empty());
        CHECK(fs.effects() == 0);
    }
}

TEST_CASE("execution mutation: cancel outcome mapping and its audit rows",
          "[execution][mutation][2146]") {
    SECTION("already finished: 409-shaped, audited denied, nothing changed") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.cancel_outcome = Outcome::kNoOp;
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob"), audit.fn());
        CHECK(out.status == S::kAlreadyFinished);
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[1].result == "denied");
    }
    SECTION("store failure: 503-shaped, audited failure") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.cancel_outcome = Outcome::kFailed;
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kCancel, "bob"), audit.fn());
        CHECK(out.status == S::kStoreFailed);
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[1].result == "failure");
    }
}

TEST_CASE("execution mutation: a THROWING effect (std or non-std) writes a failure row, is not a "
          "retryable store fault, and the exception never escapes",
          "[execution][mutation][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        for (const int kind : {1, 2}) {
            INFO("what=" << (what == ExecutionMutation::kCancel ? "cancel" : "rerun")
                         << " throw_kind=" << kind);
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            fs.effect_throws = kind;
            AuditRecorder audit{&fs};
            ExecutionMutationOutcome out;
            REQUIRE_NOTHROW(out = apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn()));
            CHECK(out.status == S::kEffectThrew);
            CHECK(out.audit_persisted);
            CHECK(fs.effects() == 1); // attempted exactly once, never re-driven
            REQUIRE(audit.rows.size() == 2);
            CHECK(audit.rows[0].result == "attempted");
            CHECK(audit.rows[1].result == "failure");
            CHECK(audit.rows[1].action == execution_mutation_audit_action(what));
            // The exception text is never echoed into the evidence row.
            CHECK(audit.rows[1].detail.find("PQerror") == std::string::npos);
            CHECK(out.new_execution_id.empty());
        }
    }
    SECTION("a failing failure-row is reported, not hidden") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.effect_throws = 2;
        AuditRecorder audit{&fs};
        audit.fail_result = "failure";
        const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                                  audit.fn());
        CHECK(out.status == S::kEffectThrew);
        CHECK_FALSE(out.audit_persisted);
    }
}

TEST_CASE("execution mutation: rerun forwards failed_only, records the NEW id, and echoes no "
          "store text",
          "[execution][mutation][2146]") {
    for (const bool failed_only : {false, true}) {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        AuditRecorder audit{&fs};
        auto r = req(ExecutionMutation::kRerun, "bob");
        r.failed_only = failed_only;
        const auto out = apply_execution_mutation(fs.ports(), r, audit.fn());
        CHECK(out.status == S::kDone);
        CHECK(out.new_execution_id == "rerun-new-1");
        CHECK(fs.effect_failed_only == failed_only);
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[0].action == "execution.rerun");
        CHECK(audit.rows[0].detail.starts_with(std::string("failed_only=") +
                                               (failed_only ? "true" : "false")));
        CHECK(audit.rows[1].result == "success");
        CHECK(audit.rows[1].target == "rerun-new-1"); // the success row names the new record
    }
    SECTION("a store failure is a 503-shaped failure with no raw text") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(ExecutionTracker::RerunError::kWriteFailed);
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob"), audit.fn());
        CHECK(out.status == S::kStoreFailed);
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[1].result == "failure");
        CHECK(audit.rows[1].detail.find("PQerror") == std::string::npos);
    }
    SECTION("the row vanishing after admission reads as not-found") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(ExecutionTracker::RerunError::kOriginalNotFound);
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob"), audit.fn());
        CHECK(out.status == S::kNotFound);
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[1].result == "denied");
    }
    SECTION("an UNREADABLE store is unavailable (retryable, failure row), never a not-found") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(ExecutionTracker::RerunError::kStoreDegraded);
        AuditRecorder audit{&fs};
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob"), audit.fn());
        CHECK(out.status == S::kStoreDegraded);
        CHECK(out.new_execution_id.empty());
        REQUIRE(audit.rows.size() == 2);
        CHECK(audit.rows[1].result == "failure");
    }
}

TEST_CASE("execution mutation: an audit-id in a detail is neutralised (CWE-117)",
          "[execution][mutation][security][2146]") {
    FakeStore fs;
    fs.exec = make_exec("alice", 1);
    AuditRecorder audit{&fs};
    auto r = req(ExecutionMutation::kRerun, "bob");
    r.execution_id = "x y=z\nforged";
    (void)apply_execution_mutation(fs.ports(), r, audit.fn());
    REQUIRE(audit.rows.size() == 2);
    const auto& d = audit.rows[1].detail;
    CHECK(d.find('\n') == std::string::npos);
    CHECK(d.find("x y=z") == std::string::npos);
}

TEST_CASE("is_valid_execution_id: the charset and bound both surfaces share",
          "[execution][mutation][2146]") {
    CHECK(is_valid_execution_id("abc-DEF_123"));
    CHECK(is_valid_execution_id(std::string(128, 'a')));
    CHECK_FALSE(is_valid_execution_id(""));
    CHECK_FALSE(is_valid_execution_id(std::string(129, 'a')));
    CHECK_FALSE(is_valid_execution_id("a b"));
    CHECK_FALSE(is_valid_execution_id("a/b"));
    CHECK_FALSE(is_valid_execution_id("a\nb"));
    CHECK_FALSE(is_valid_execution_id("a=b"));
}

// ── the legacy-equivalent events (execution.completed / execution.created) ─────────────

TEST_CASE("execution mutation: a successful cancel publishes the legacy execution.completed event "
          "once, after the success row",
          "[execution][mutation][events][2146]") {
    FakeStore fs;
    fs.exec = make_exec("alice", 1);
    AuditRecorder audit{&fs};
    EmitRecorder emit{&fs};
    const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                              audit.fn(), emit.hook());
    CHECK(out.status == S::kDone);
    REQUIRE(emit.events.size() == 1);
    CHECK(emit.events[0].type == "execution.completed");
    // Exactly the legacy route's shape (execution_routes.cpp): attrs {status}, payload {execution_id}.
    CHECK(emit.events[0].attrs == nlohmann::json{{"status", "cancelled"}});
    CHECK(emit.events[0].payload == nlohmann::json{{"execution_id", "exec-1"}});
    // Evidence first, then the effect, then the event.
    const auto success = std::ranges::find(fs.events, "audit:success");
    const auto event = std::ranges::find(fs.events, "emit:execution.completed");
    REQUIRE(success != fs.events.end());
    REQUIRE(event != fs.events.end());
    CHECK(success < event);
}

TEST_CASE("execution mutation: a successful rerun publishes the legacy execution.created event "
          "naming the NEW id and its parent",
          "[execution][mutation][events][2146]") {
    FakeStore fs;
    fs.exec = make_exec("alice", 1);
    AuditRecorder audit{&fs};
    EmitRecorder emit{&fs};
    const auto out = apply_execution_mutation(fs.ports(), req(ExecutionMutation::kRerun, "bob"),
                                              audit.fn(), emit.hook());
    CHECK(out.status == S::kDone);
    REQUIRE(emit.events.size() == 1);
    CHECK(emit.events[0].type == "execution.created");
    CHECK(emit.events[0].attrs.is_null()); // legacy passes `{}`
    CHECK(emit.events[0].payload == nlohmann::json{{"execution_id", "rerun-new-1"},
                                                   {"parent_id", "exec-1"},
                                                   {"trigger", "rerun"}});
}

TEST_CASE("execution mutation: no event on any refusal, denial, failure or throwing effect",
          "[execution][mutation][events][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        const char* const w = what == ExecutionMutation::kCancel ? "cancel" : "rerun";
        SECTION(std::string(w) + ": empty principal") {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            AuditRecorder audit{&fs};
            EmitRecorder emit{&fs};
            (void)apply_execution_mutation(fs.ports(), req(what, ""), audit.fn(), emit.hook());
            CHECK(emit.events.empty());
        }
        SECTION(std::string(w) + ": unknown id (unconfined)") {
            FakeStore fs;
            AuditRecorder audit{&fs};
            EmitRecorder emit{&fs};
            (void)apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn(), emit.hook());
            CHECK(emit.events.empty());
        }
        SECTION(std::string(w) + ": hidden from a confined caller") {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            fs.statuses = {st("a"), st("b")};
            AuditRecorder audit{&fs};
            EmitRecorder emit{&fs};
            const auto out = apply_execution_mutation(fs.ports(), req(what, "bob", scope_of({"a"})),
                                                      audit.fn(), emit.hook());
            CHECK(out.status == S::kNotFound);
            CHECK(emit.events.empty());
        }
        SECTION(std::string(w) + ": degraded admission read") {
            FakeStore fs;
            fs.degrade_exec = true;
            AuditRecorder audit{&fs};
            EmitRecorder emit{&fs};
            (void)apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn(), emit.hook());
            CHECK(emit.events.empty());
        }
        SECTION(std::string(w) + ": the attempted row is not durable, so no effect and no event") {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            AuditRecorder audit{&fs};
            audit.fail_result = "attempted";
            EmitRecorder emit{&fs};
            const auto out =
                apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn(), emit.hook());
            CHECK(out.status == S::kAuditFailed);
            CHECK(fs.effects() == 0);
            CHECK(emit.events.empty());
        }
        SECTION(std::string(w) + ": the effect throws") {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            fs.effect_throws = 1;
            AuditRecorder audit{&fs};
            EmitRecorder emit{&fs};
            const auto out =
                apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn(), emit.hook());
            CHECK(out.status == S::kEffectThrew);
            CHECK(emit.events.empty());
        }
    }
    SECTION("cancel: already finished") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.cancel_outcome = Outcome::kNoOp;
        AuditRecorder audit{&fs};
        EmitRecorder emit{&fs};
        (void)apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                       audit.fn(), emit.hook());
        CHECK(emit.events.empty());
    }
    SECTION("cancel: store failure") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.cancel_outcome = Outcome::kFailed;
        AuditRecorder audit{&fs};
        EmitRecorder emit{&fs};
        (void)apply_execution_mutation(fs.ports(), req(ExecutionMutation::kCancel, "bob"),
                                       audit.fn(), emit.hook());
        CHECK(emit.events.empty());
    }
    for (const auto err : {ExecutionTracker::RerunError::kOriginalNotFound,
                           ExecutionTracker::RerunError::kStoreDegraded,
                           ExecutionTracker::RerunError::kWriteFailed}) {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(err);
        AuditRecorder audit{&fs};
        EmitRecorder emit{&fs};
        (void)apply_execution_mutation(fs.ports(), req(ExecutionMutation::kRerun, "bob"),
                                       audit.fn(), emit.hook());
        CHECK(emit.events.empty());
    }
}

TEST_CASE("execution mutation: a throwing event hook never changes the outcome (best effort)",
          "[execution][mutation][events][2146]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        AuditRecorder audit{&fs};
        EmitRecorder emit{&fs};
        emit.throws = true;
        ExecutionMutationOutcome out;
        REQUIRE_NOTHROW(out = apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn(),
                                                       emit.hook()));
        CHECK(out.status == S::kDone);
        CHECK(out.audit_persisted);
        CHECK(emit.events.size() == 1); // attempted once, never re-driven
        CHECK(fs.effects() == 1);
    }
}

TEST_CASE("execution mutation: every refusal that writes a denial/failure row carries its persistence "
          "(ca8-2), and a refusal that owes no row reports persisted",
          "[execution][mutation][security][2146][ca8-2]") {
    for (const auto what : {ExecutionMutation::kCancel, ExecutionMutation::kRerun}) {
        // The loop value is IN each SECTION's name: Catch2 identifies a section by its name, so
        // identically named sections in a loop run on the first iteration only (qe-b1).
        const std::string w = what == ExecutionMutation::kCancel ? "cancel" : "rerun";
        INFO("what=" << w);
        SECTION(w + ": confined caller probing a nonexistent id: the denied row is lost") {
            FakeStore fs; // no execution at all
            AuditRecorder audit{&fs};
            audit.fail_result = "denied";
            const auto out =
                apply_execution_mutation(fs.ports(), req(what, "bob", scope_of({"a"})), audit.fn());
            CHECK(out.status == S::kNotFound);
            CHECK_FALSE(out.audit_persisted);
        }
        SECTION(w + ": confined caller probing a hidden id: the denied row is lost") {
            FakeStore fs;
            fs.exec = make_exec("alice", 1);
            fs.statuses = {st("hidden")};
            AuditRecorder audit{&fs};
            audit.fail_result = "denied";
            const auto out =
                apply_execution_mutation(fs.ports(), req(what, "bob", scope_of({"a"})), audit.fn());
            CHECK(out.status == S::kNotFound);
            CHECK_FALSE(out.audit_persisted);
            CHECK(fs.effects() == 0);
        }
        SECTION(w + ": control: the same probe with a healthy sink reports persisted") {
            FakeStore fs;
            AuditRecorder audit{&fs};
            const auto out =
                apply_execution_mutation(fs.ports(), req(what, "bob", scope_of({"a"})), audit.fn());
            CHECK(out.status == S::kNotFound);
            CHECK(out.audit_persisted);
        }
        SECTION(w + ": an unconfined unknown id owes no row, so a failing sink changes nothing") {
            FakeStore fs;
            AuditRecorder audit{&fs};
            audit.fail_result = "denied";
            const auto out = apply_execution_mutation(fs.ports(), req(what, "bob"), audit.fn());
            CHECK(out.status == S::kNotFound);
            CHECK(out.audit_persisted);
            CHECK(audit.rows.empty());
        }
    }
    SECTION("rerun: the original vanished after admission, the denied row is lost") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(ExecutionTracker::RerunError::kOriginalNotFound);
        AuditRecorder audit{&fs};
        audit.fail_result = "denied";
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob"), audit.fn());
        CHECK(out.status == S::kNotFound);
        CHECK_FALSE(out.audit_persisted);
    }
    SECTION("rerun: an unreadable store, the failure row is lost") {
        FakeStore fs;
        fs.exec = make_exec("alice", 1);
        fs.rerun_result = std::unexpected(ExecutionTracker::RerunError::kStoreDegraded);
        AuditRecorder audit{&fs};
        audit.fail_result = "failure";
        const auto out = apply_execution_mutation(
            fs.ports(), req(ExecutionMutation::kRerun, "bob"), audit.fn());
        CHECK(out.status == S::kStoreDegraded);
        CHECK_FALSE(out.audit_persisted);
    }
}

// ── the REST v1 routes ──────────────────────────────────────────────────────

namespace {

struct RestHarness {
    yuzu::MetricsRegistry metrics;
    yuzu::server::test::TestRouteSink sink;
    FakeStore store;
    std::vector<AuditRow> audit_rows;
    std::string audit_fail_result;
    bool perm_grant{true};
    bool fleet_admit{true};
    authz::VisibleSet scope{std::nullopt};
    std::string username{"bob"};
    int dispatch_calls{0};
    struct Emitted {
        std::string type;
        nlohmann::json attrs, payload;
    };
    std::vector<Emitted> emitted;
    bool emit_wired{true};
    bool emit_throws{false};
    RestApiV1 api;

    explicit RestHarness(bool wire_ports = true, bool wire_fleet_read = true,
                         bool wire_audit = true) {
        if (wire_ports)
            api.set_execution_mutation_ports_for_test(store.ports());
        if (emit_wired)
            api.set_emit_event_fn([this](const std::string& type, const httplib::Request&,
                                         const nlohmann::json& attrs,
                                         const nlohmann::json& payload) {
                emitted.push_back({type, attrs, payload});
                if (emit_throws)
                    throw std::runtime_error("analytics sink blew up");
            });
        auto auth_fn = [this](const httplib::Request&,
                              httplib::Response&) -> std::optional<auth::Session> {
            auth::Session s;
            s.username = username;
            s.role = auth::Role::admin;
            return s;
        };
        auto perm_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                              const std::string&) -> bool {
            if (!perm_grant) {
                res.status = 403;
                return false;
            }
            return true;
        };
        auto fleet_fn = [this](const httplib::Request&, httplib::Response& res, const std::string&,
                               const std::string&) -> authz::FleetReadGate {
            if (!fleet_admit) {
                res.status = 403;
                return {false, authz::deny_all()};
            }
            return {true, scope};
        };
        auto audit_fn = [this](const httplib::Request&, const std::string& a, const std::string& r,
                               const std::string& tt, const std::string& ti,
                               const std::string& d) -> bool {
            audit_rows.push_back({a, r, ti, d});
            store.events.push_back("audit:" + r);
            CHECK(tt == "execution");
            return r != audit_fail_result;
        };
        // A dispatch seam that must never be reached: neither mutation sends anything to a device.
        auto dispatch_fn = [this](auto&&...) {
            ++dispatch_calls;
            return ConfinedDispatchOutcome{};
        };
        api.register_routes(sink, auth_fn, perm_fn,
                            wire_audit ? RestApiV1::AuditFn(audit_fn) : RestApiV1::AuditFn{},
                            /*rbac_store=*/nullptr,
                            /*mgmt_store=*/nullptr,
                            /*token_store=*/nullptr,
                            /*quarantine_store=*/nullptr,
                            /*response_store=*/nullptr,
                            /*instruction_store=*/nullptr,
                            /*execution_tracker=*/nullptr, // the ports seam stands in for it
                            /*schedule_engine=*/nullptr,
                            /*approval_manager=*/nullptr,
                            /*tag_store=*/nullptr,
                            /*audit_store=*/nullptr,
                            /*service_group_fn=*/{},
                            /*tag_push_fn=*/{},
                            /*inventory_store=*/nullptr,
                            /*product_pack_store=*/nullptr,
                            /*sw_deploy_store=*/nullptr,
                            /*device_token_store=*/nullptr,
                            /*license_store=*/nullptr,
                            /*guaranteed_state_store=*/nullptr,
                            /*metrics_registry=*/&metrics,
                            /*session_revoke_fn=*/{},
                            /*execution_event_bus=*/nullptr,
                            /*result_set_store=*/nullptr,
                            /*command_dispatch_fn=*/RestApiV1::CommandDispatchFn(dispatch_fn),
                            /*step_up_fn=*/{},
                            /*guardian_push_fn=*/{},
                            /*dex_perf_fn=*/{},
                            /*network_api=*/{},
                            /*lockout_clear_fn=*/{},
                            /*baseline_store=*/nullptr,
                            /*scoped_perm_fn=*/{},
                            /*software_inventory_store=*/nullptr,
                            /*response_scope_fn=*/{},
                            /*engine_principal_store=*/nullptr,
                            /*access_review_store=*/nullptr,
                            /*auth_db=*/nullptr,
                            /*directory_sync=*/nullptr,
                            /*stream_budget=*/nullptr,
                            /*exec_visible_fn=*/{},
                            /*list_read_fn=*/{},
                            /*fleet_read_fn=*/wire_fleet_read ? RestApiV1::FleetReadFn(fleet_fn)
                                                              : RestApiV1::FleetReadFn{});
    }
};

nlohmann::json body_of(const httplib::Response& r) { return nlohmann::json::parse(r.body); }

std::string strip_cid(std::string s) {
    return std::regex_replace(s, std::regex("cid=[^ ]*"), "cid=X");
}

} // namespace

TEST_CASE("REST executions cancel/rerun: both routes are registered",
          "[rest][executions][mutation][2146]") {
    RestHarness h;
    bool cancel = false, rerun = false;
    for (const auto& [m, p] : h.sink.registered_routes()) {
        cancel = cancel || (m == "POST" && p.ends_with("/cancel") &&
                            p.starts_with("/api/v1/executions/"));
        rerun = rerun || (m == "POST" && p.ends_with("/rerun") &&
                          p.starts_with("/api/v1/executions/"));
    }
    CHECK(cancel);
    CHECK(rerun);
}

TEST_CASE("REST POST cancel: unconfined caller cancels; evidence precedes the effect; nothing is "
          "dispatched",
          "[rest][executions][mutation][2146]") {
    RestHarness h;
    h.store.exec = make_exec("alice", 1);
    auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
    REQUIRE(res);
    CHECK(res->status == 200);
    const auto data = body_of(*res)["data"];
    CHECK(data["execution_id"] == "exec-1");
    CHECK(data["status"] == "cancelled");
    CHECK(h.store.cancel_calls == 1);
    CHECK(h.store.effect_user == "bob");
    REQUIRE(h.audit_rows.size() == 2);
    CHECK(h.audit_rows[0].action == "execution.cancel");
    CHECK(h.audit_rows[0].result == "attempted");
    CHECK(h.audit_rows[1].result == "success");
    CHECK(h.store.events.size() >= 3);
    CHECK(std::ranges::find(h.store.events, "audit:attempted") <
          std::ranges::find(h.store.events, "effect:cancel"));
    CHECK(h.dispatch_calls == 0); // the send set is empty
    CHECK(res->get_header_value("Sec-Audit-Failed").empty());
}

TEST_CASE("REST POST cancel: confined caller needs complete cohort visibility",
          "[rest][executions][mutation][confinement][security][2146]") {
    SECTION("full cohort visible") {
        RestHarness h;
        h.scope = scope_of({"a", "b"});
        h.store.exec = make_exec("alice", 2);
        h.store.statuses = {st("a"), st("b")};
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(h.store.cancel_calls == 1);
    }
    SECTION("partial visibility denies with the uniform 404") {
        RestHarness h;
        h.scope = scope_of({"a"});
        h.store.exec = make_exec("alice", 2);
        h.store.statuses = {st("a"), st("hidden")};
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(h.store.effects() == 0);
        REQUIRE(h.audit_rows.size() == 1);
        CHECK(h.audit_rows[0].result == "denied");
    }
}

TEST_CASE("REST POST cancel/rerun: hidden and nonexistent produce the same response and audit",
          "[rest][executions][mutation][confinement][security][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        RestHarness missing, hidden;
        missing.scope = hidden.scope = scope_of({"a"});
        hidden.store.exec = make_exec("alice", 1);
        hidden.store.statuses = {st("hidden")};
        const std::string path = std::string("/api/v1/executions/exec-1/") + verb;
        auto a = missing.sink.Post(path, "");
        auto b = hidden.sink.Post(path, "");
        REQUIRE(a);
        REQUIRE(b);
        CHECK(a->status == 404);
        CHECK(b->status == 404);
        auto ja = body_of(*a), jb = body_of(*b);
        CHECK(ja["error"]["message"] == jb["error"]["message"]);
        CHECK(ja["error"]["code"] == jb["error"]["code"]);
        REQUIRE(missing.audit_rows.size() == 1);
        REQUIRE(hidden.audit_rows.size() == 1);
        CHECK(missing.audit_rows[0].action == hidden.audit_rows[0].action);
        CHECK(missing.audit_rows[0].result == hidden.audit_rows[0].result);
        CHECK(missing.audit_rows[0].target == hidden.audit_rows[0].target);
        CHECK(strip_cid(missing.audit_rows[0].detail) == strip_cid(hidden.audit_rows[0].detail));
        CHECK(missing.store.exec_reads == hidden.store.exec_reads);
        CHECK(missing.store.status_reads == hidden.store.status_reads);
        CHECK(missing.store.effects() == 0);
        CHECK(hidden.store.effects() == 0);
    }
}

TEST_CASE("REST POST cancel/rerun: no resolved principal is refused, never run as 'unknown'",
          "[rest][executions][mutation][security][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        for (const bool confined : {false, true}) {
            RestHarness h;
            h.username = "";
            if (confined)
                h.scope = scope_of({"a"});
            h.store.exec = make_exec("", 1);
            auto res = h.sink.Post(std::string("/api/v1/executions/exec-1/") + verb, "");
            REQUIRE(res);
            CHECK(res->status == 503);
            // Permanent for this credential: no retry hint, and the remediation says what to do.
            CHECK(body_of(*res)["error"]["retry_after_ms"].is_null());
            CHECK(body_of(*res)["error"]["remediation"].is_string());
            CHECK(h.store.exec_reads == 0);
            CHECK(h.store.effects() == 0);
            CHECK(h.audit_rows.empty());
        }
    }
}

TEST_CASE("REST POST cancel/rerun: an attempted row that cannot be saved refuses with 503 and "
          "Sec-Audit-Failed, changing nothing",
          "[rest][executions][mutation][security][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        RestHarness h;
        h.audit_fail_result = "attempted";
        h.store.exec = make_exec("alice", 1);
        auto res = h.sink.Post(std::string("/api/v1/executions/exec-1/") + verb, "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(h.store.effects() == 0);
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
    }
}

TEST_CASE("REST POST cancel/rerun: an UNWIRED audit sink is refused with 503 and Sec-Audit-Failed, "
          "never treated as audit-off",
          "[rest][executions][mutation][security][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        RestHarness h(/*wire_ports=*/true, /*wire_fleet_read=*/true, /*wire_audit=*/false);
        h.store.exec = make_exec("alice", 1);
        auto res = h.sink.Post(std::string("/api/v1/executions/exec-1/") + verb, "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        // Refused before any read or effect, and nothing reached a device.
        CHECK(h.store.exec_reads == 0);
        CHECK(h.store.effects() == 0);
        CHECK(h.dispatch_calls == 0);
        CHECK(h.audit_rows.empty());
        // A server defect, not a transient fault: no retry hint.
        CHECK(body_of(*res)["error"]["retry_after_ms"].is_null());
    }
}

TEST_CASE("REST POST cancel/rerun: a throwing effect is a 500 with NO retry hint, a failure audit "
          "row, and nothing dispatched",
          "[rest][executions][mutation][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        for (const int kind : {1, 2}) {
            INFO("verb=" << verb << " throw_kind=" << kind);
            RestHarness h;
            h.store.exec = make_exec("alice", 1);
            h.store.effect_throws = kind;
            auto res = h.sink.Post(std::string("/api/v1/executions/exec-1/") + verb, "");
            REQUIRE(res);
            CHECK(res->status == 500);
            CHECK(h.store.effects() == 1);
            CHECK(h.dispatch_calls == 0);
            const auto err = body_of(*res)["error"];
            CHECK(err["retry_after_ms"].is_null());
            CHECK(err["code"] == 500);
            // No retry wording anywhere in the body, and no exception text.
            CHECK(err["message"].get<std::string>().find("retry") == std::string::npos);
            CHECK(err.value("remediation", std::string{}).find("retry") == std::string::npos);
            // #3844: a rerun never changes the original, so only its children show a record.
            const auto advice = err.value("remediation", std::string{});
            CHECK((advice.find("/children") != std::string::npos) ==
                  (std::string(verb) == "rerun"));
            if (std::string(verb) == "cancel")
                CHECK(advice.find("read the execution") != std::string::npos);
            CHECK(res->body.find("PQerror") == std::string::npos);
            REQUIRE(h.audit_rows.size() == 2);
            CHECK(h.audit_rows[0].result == "attempted");
            CHECK(h.audit_rows[1].result == "failure");
            CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        }
    }
    SECTION("a lost failure row sets Sec-Audit-Failed but the error still stands") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        h.store.effect_throws = 2;
        h.audit_fail_result = "failure";
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 500);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
}

TEST_CASE("REST POST cancel/rerun: a lost denial/failure row on a refusal sets Sec-Audit-Failed "
          "without changing the refusal (ca8-2)",
          "[rest][executions][mutation][security][2146][ca8-2]") {
    for (const char* verb : {"cancel", "rerun"}) {
        const std::string path = std::string("/api/v1/executions/exec-1/") + verb;
        INFO("verb=" << verb);
        // The verb is IN each SECTION's name (identically named sections in a loop run once).
        SECTION(std::string(verb) + ": a confined caller probing a hidden id, denied row lost") {
            RestHarness h;
            h.scope = scope_of({"a"});
            h.audit_fail_result = "denied";
            h.store.exec = make_exec("alice", 1);
            h.store.statuses = {st("hidden")};
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 404);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
            CHECK(h.store.effects() == 0);
        }
        SECTION(std::string(verb) + ": a confined caller probing a nonexistent id, denied row lost") {
            RestHarness h;
            h.scope = scope_of({"a"});
            h.audit_fail_result = "denied";
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 404);
            CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        }
        SECTION(std::string(verb) + ": control: the same probe with a healthy sink carries no header") {
            RestHarness h;
            h.scope = scope_of({"a"});
            h.store.exec = make_exec("alice", 1);
            h.store.statuses = {st("hidden")};
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 404);
            CHECK(res->get_header_value("Sec-Audit-Failed").empty());
        }
    }
    SECTION("rerun: the original vanished after admission, denied row lost") {
        RestHarness h;
        h.audit_fail_result = "denied";
        h.store.exec = make_exec("alice", 4);
        h.store.rerun_result = std::unexpected(ExecutionTracker::RerunError::kOriginalNotFound);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 404);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("rerun: an unreadable store, failure row lost") {
        RestHarness h;
        h.audit_fail_result = "failure";
        h.store.exec = make_exec("alice", 4);
        h.store.rerun_result = std::unexpected(ExecutionTracker::RerunError::kStoreDegraded);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
    }
    SECTION("an unreadable admission read writes no row, so there is nothing to flag") {
        RestHarness h;
        h.audit_fail_result = "denied";
        h.store.degrade_exec = true;
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(res->get_header_value("Sec-Audit-Failed").empty());
    }
}

TEST_CASE("REST POST cancel: 409 for an already-finished execution, 503 for a store failure",
          "[rest][executions][mutation][2146]") {
    SECTION("409") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        h.store.cancel_outcome = Outcome::kNoOp;
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 409);
        REQUIRE(h.audit_rows.size() == 2);
        CHECK(h.audit_rows[1].result == "denied");
    }
    SECTION("503 on a failed write, with a retry hint") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        h.store.cancel_outcome = Outcome::kFailed;
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
        // #3844: the write is not confirmed, so the caller reads before retrying.
        CHECK(body_of(*res)["error"]
                  .value("remediation", std::string{})
                  .find("read the execution") != std::string::npos);
        CHECK(body_of(*res)["error"]["message"].get<std::string>().find(
                  "could not be confirmed") != std::string::npos);
        REQUIRE(h.audit_rows.size() == 2);
        CHECK(h.audit_rows[1].result == "failure");
    }
    SECTION("503 on a degraded admission read") {
        RestHarness h;
        h.store.degrade_exec = true;
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(h.audit_rows.empty());
    }
    SECTION("an outcome row lost after the effect keeps the 200 and flags the gap") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        h.audit_fail_result = "success";
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 200);
        CHECK(res->get_header_value("Sec-Audit-Failed") == "true");
        CHECK(h.store.cancel_calls == 1);
    }
}

TEST_CASE("REST POST rerun: failed_only is a boolean; nothing is dispatched to any device",
          "[rest][executions][mutation][2146]") {
    SECTION("failed_only true") {
        RestHarness h;
        h.store.exec = make_exec("alice", 4);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", R"({"failed_only":true})");
        REQUIRE(res);
        CHECK(res->status == 201);
        const auto data = body_of(*res)["data"];
        CHECK(data["execution_id"] == "rerun-new-1");
        CHECK(data["rerun_of"] == "exec-1");
        CHECK(data["status"] == "pending");
        CHECK(data["failed_only"] == true);
        CHECK(data["dispatched_to_devices"] == false);
        CHECK(h.store.effect_failed_only);
        CHECK(h.dispatch_calls == 0); // the send set is empty
        REQUIRE(h.audit_rows.size() == 2);
        CHECK(h.audit_rows[0].action == "execution.rerun");
        CHECK(h.audit_rows[0].result == "attempted");
        CHECK(h.audit_rows[1].target == "rerun-new-1");
    }
    SECTION("failed_only false, and an empty body means false") {
        for (const char* body : {R"({"failed_only":false})", "", "{}"}) {
            RestHarness h;
            h.store.exec = make_exec("alice", 4);
            auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", body);
            REQUIRE(res);
            CHECK(res->status == 201);
            CHECK_FALSE(h.store.effect_failed_only);
            CHECK(body_of(*res)["data"]["failed_only"] == false);
            CHECK(h.dispatch_calls == 0);
        }
    }
    SECTION("the legacy scope=failed_only spelling and any other field are a 400, never a full "
            "rerun") {
        for (const char* body : {R"({"scope":"failed_only"})", R"({"failed_only":true,"x":1})",
                                 R"({"failed_only":"true"})", R"({"failed_only":1})", "[]",
                                 "not json", R"("failed_only")"}) {
            RestHarness h;
            h.store.exec = make_exec("alice", 4);
            auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", body);
            REQUIRE(res);
            INFO(body);
            CHECK(res->status == 400);
            CHECK(h.store.exec_reads == 0);
            CHECK(h.store.effects() == 0);
            CHECK(h.audit_rows.empty());
        }
    }
    SECTION("a store failure creating the record is a 503") {
        RestHarness h;
        h.store.exec = make_exec("alice", 4);
        h.store.rerun_result = std::unexpected(ExecutionTracker::RerunError::kWriteFailed);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
        // #3844: a record may have been stored; only the original's children show it.
        CHECK(body_of(*res)["error"]
                  .value("remediation", std::string{})
                  .find("/children") != std::string::npos);
        CHECK(body_of(*res)["error"]["message"].get<std::string>().find(
                  "could not be confirmed") != std::string::npos);
    }
    SECTION("an UNREADABLE original is a 503 (never a 404) with a failure row") {
        RestHarness h;
        h.store.exec = make_exec("alice", 4);
        h.store.rerun_result = std::unexpected(ExecutionTracker::RerunError::kStoreDegraded);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 503);
        CHECK(body_of(*res)["error"]["retry_after_ms"] == 5000);
        REQUIRE(h.audit_rows.size() == 2);
        CHECK(h.audit_rows[1].result == "failure");
    }
    SECTION("a row that vanished after admission is the uniform 404") {
        RestHarness h;
        h.store.exec = make_exec("alice", 4);
        h.store.rerun_result = std::unexpected(ExecutionTracker::RerunError::kOriginalNotFound);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 404);
        REQUIRE(h.audit_rows.size() == 2);
        CHECK(h.audit_rows[1].result == "denied");
    }
}

TEST_CASE("REST POST cancel/rerun: the gates run before any store read",
          "[rest][executions][mutation][security][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        const std::string path = std::string("/api/v1/executions/exec-1/") + verb;
        SECTION(std::string(verb) + ": permission denied") {
            RestHarness h;
            h.perm_grant = false;
            h.store.exec = make_exec("alice", 1);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.store.exec_reads == 0);
            CHECK(h.audit_rows.empty());
        }
        SECTION(std::string(verb) + ": fleet-read denied") {
            RestHarness h;
            h.fleet_admit = false;
            h.store.exec = make_exec("alice", 1);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.store.exec_reads == 0);
        }
        SECTION(std::string(verb) + ": fleet gate unwired fails closed") {
            RestHarness h(true, /*wire_fleet_read=*/false);
            h.store.exec = make_exec("alice", 1);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(h.store.exec_reads == 0);
        }
        SECTION(std::string(verb) + ": no tracker and no ports is a 503") {
            RestHarness h(/*wire_ports=*/false);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 503);
        }
    }
}

TEST_CASE("REST POST cancel/rerun: each publishes its legacy event exactly once on success",
          "[rest][executions][mutation][events][2146]") {
    SECTION("cancel -> execution.completed") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        auto res = h.sink.Post("/api/v1/executions/exec-1/cancel", "");
        REQUIRE(res);
        CHECK(res->status == 200);
        REQUIRE(h.emitted.size() == 1);
        CHECK(h.emitted[0].type == "execution.completed");
        CHECK(h.emitted[0].attrs == nlohmann::json{{"status", "cancelled"}});
        CHECK(h.emitted[0].payload == nlohmann::json{{"execution_id", "exec-1"}});
    }
    SECTION("rerun -> execution.created") {
        RestHarness h;
        h.store.exec = make_exec("alice", 1);
        auto res = h.sink.Post("/api/v1/executions/exec-1/rerun", "");
        REQUIRE(res);
        CHECK(res->status == 201);
        REQUIRE(h.emitted.size() == 1);
        CHECK(h.emitted[0].type == "execution.created");
        CHECK(h.emitted[0].payload["execution_id"] == "rerun-new-1");
        CHECK(h.emitted[0].payload["parent_id"] == "exec-1");
        CHECK(h.emitted[0].payload["trigger"] == "rerun");
    }
}

TEST_CASE("REST POST cancel/rerun: no event on a refusal, and a throwing emitter never fails the "
          "request",
          "[rest][executions][mutation][events][2146]") {
    for (const char* verb : {"cancel", "rerun"}) {
        const std::string path = std::string("/api/v1/executions/exec-1/") + verb;
        SECTION(std::string(verb) + ": unknown id") {
            RestHarness h;
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 404);
            CHECK(h.emitted.empty());
        }
        SECTION(std::string(verb) + ": hidden from a confined caller") {
            RestHarness h;
            h.scope = scope_of({"a"});
            h.store.exec = make_exec("alice", 1);
            h.store.statuses = {st("a"), st("b")};
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 404);
            CHECK(h.emitted.empty());
        }
        SECTION(std::string(verb) + ": attempted row not durable") {
            RestHarness h;
            h.store.exec = make_exec("alice", 1);
            h.audit_fail_result = "attempted";
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 503);
            CHECK(h.emitted.empty());
        }
        SECTION(std::string(verb) + ": gate refusal") {
            RestHarness h;
            h.perm_grant = false;
            h.store.exec = make_exec("alice", 1);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK(res->status == 403);
            CHECK(h.emitted.empty());
        }
        SECTION(std::string(verb) + ": a throwing emitter does not fail a successful request") {
            RestHarness h;
            h.emit_throws = true;
            h.store.exec = make_exec("alice", 1);
            auto res = h.sink.Post(path, "");
            REQUIRE(res);
            CHECK((res->status == 200 || res->status == 201));
            CHECK(h.emitted.size() == 1);
            CHECK(h.metrics.counter("yuzu_server_event_emit_failed_total",
                                    {{"event_type", std::string(verb) == "cancel" ? "execution.completed"
                                                                              : "execution.created"}})
                      .value() == 1);
        }
    }
}
