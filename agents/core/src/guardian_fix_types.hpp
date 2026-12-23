#pragma once

/**
 * guardian_fix_types.hpp - the interfaces between spark detection and a
 * Guardian fix component.
 *
 * Spark stays a trigger. An evaluation of an enforce rule is described by a
 * FixSignal; the policy that decides when to fix consumes it, calls IFixActions
 * to change the endpoint, and reports back through IFixPort.
 *
 * Declarations only: nothing in this header reads or writes endpoint state.
 */

#include <yuzu/agent/guard.hpp> // GuardDrift
#include <yuzu/agent/spark.hpp> // SparkSpec

#include "guardian_rule_eval.hpp" // RuleAssertion, EvalReason, ComplianceVerdict

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>

namespace yuzu::agent {

/// One evaluation pass of one enforce rule.
struct FixSignal {
    std::string key; ///< spark_key of the armed spark
    std::string rule_id;
    std::uint64_t generation{0}; ///< the armed rule generation that was evaluated
    EvalReason reason{EvalReason::Convergence};
    ComplianceVerdict verdict{ComplianceVerdict::Unknown};
    bool would_report{false}; ///< the observer owes a report of this drift
    GuardDrift drift;         ///< identity and detected/expected values of this pass
    SparkSpec spec;           ///< the watch target: hive and key, or service name
    RuleAssertion assertion;  ///< the desired state and the retry policy
    std::int64_t detected_wall_ns{0}; ///< wall clock at this pass's verdict
    bool repushed{false}; ///< a push re-delivered this unchanged rule since its last signal
};

/// What one fix attempt did.
struct FixOutcome {
    bool attempted{false};
    bool success{false};
    bool already_compliant{false}; ///< the pre-write re-read matched, so nothing was written
    std::string action;            ///< e.g. "registry-write", "service-start"
    std::uint64_t latency_us{0};
    bool target_absent{false}; ///< a start found no such service: try again on a timer
    /// What the pre-write read saw, when it could tell.
    std::optional<ReadResult<RegistrySnapshot>> registry_seen;
    std::optional<ReadResult<ServiceRunState>> service_seen;
    std::uint64_t read_latency_us{0}; ///< how long the registry read took
};

/// The pre-write reads of one fix pass. The evaluation that follows judges and reports
/// each rule whose first ask was admitted by what it read before its own write; every other
/// rule of the key, and a generation armed since, by a live read.
struct FixPreRead {
    struct Written {
        std::uint64_t generation{0};
        std::optional<ReadResult<RegistrySnapshot>> registry;
        std::optional<ReadResult<ServiceRunState>> service;
        std::uint64_t latency_us{0}; ///< reported as the drift's detection latency
        bool fixed{false};           ///< the write succeeded
    };
    std::map<std::string, Written> written; ///< by rule id

    /// Null unless this generation of the rule was admitted to write in this pass.
    [[nodiscard]] const Written* of(const std::string& rule_id, std::uint64_t generation) const {
        const auto it = written.find(rule_id);
        return it != written.end() && it->second.generation == generation ? &it->second : nullptr;
    }
};

/// What the pre-write read found.
struct FixObservation {
    ComplianceVerdict verdict{ComplianceVerdict::Unknown};
    std::string detected; ///< the live value or state, as a drift record spells it
};

/// Asked between the read and the write. False = do not write. An action that makes a
/// further mutating call in the same apply() asks again immediately before it, with the same
/// observation; a gate answers a repeat without side effects. A repeat narrows, but cannot
/// close, the window in which a withdrawal or edit goes unnoticed: no lock is held across the
/// call.
using FixGate = std::function<bool(const FixObservation&)>;

/// Changes endpoint state toward a rule's desired state. Takes only a target and
/// a desired state, so an implementation needs no Guardian rule or event types.
class IFixActions {
public:
    virtual ~IFixActions() = default;
    /// Read, ask `may_write` unless the target is already compliant, then write. An
    /// empty gate writes. A further mutating call asks again (see FixGate).
    [[nodiscard]] virtual FixOutcome apply(const SparkSpec& target, const RuleAssertion& desired,
                                           const FixGate& may_write) noexcept = 0;
    [[nodiscard]] FixOutcome apply(const SparkSpec& target,
                                   const RuleAssertion& desired) noexcept {
        return apply(target, desired, FixGate{});
    }
};

/// What the fix component needs from the runtime that produced the signals.
class IFixPort {
public:
    virtual ~IFixPort() = default;
    /// True while `generation` is still the armed generation of `rule_id`.
    [[nodiscard]] virtual bool still_current(const std::string& rule_id,
                                             std::uint64_t generation) const = 0;
    /// Ask for a fresh evaluation of `key`.
    virtual void request_recheck(const std::string& key) = 0;
    /// Store a fix result or drift record, stamped with the time the drift was
    /// detected: for a written rule its pre-write read, and for a rule the gate of an
    /// event's fix pass refused, the evaluation that follows that pass's writes.
    /// False = not stored, the caller retries. A record of a write or key create already
    /// made is stored even for a stale generation; other stale records are dropped
    /// (returns true).
    [[nodiscard]] virtual bool report(const std::string& rule_id, std::uint64_t generation,
                                      const GuardDrift& record, std::int64_t detected_wall_ns) = 0;
    /// The rule is not being fixed: its write is not finished past its deadline, or it was
    /// refused a write behind a call that is. False = not stored, the caller retries. A
    /// stale generation returns true: nothing is stored.
    [[nodiscard]] virtual bool report_stalled(const std::string& rule_id,
                                              std::uint64_t generation) = 0;
    /// Forget the verdict last sent for this rule, so its next pass sends one again.
    virtual void restate(const std::string& /*rule_id*/, std::uint64_t /*generation*/) {}
    /// A write just succeeded and its record is still to come: the compliant read that
    /// follows is not a change of its own.
    virtual void mark_fixed(const std::string& /*rule_id*/, std::uint64_t /*generation*/) {}
};

} // namespace yuzu::agent
