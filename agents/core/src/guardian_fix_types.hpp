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
};

/// What one fix attempt did.
struct FixOutcome {
    bool attempted{false};
    bool success{false};
    bool already_compliant{false}; ///< the pre-write re-read matched, so nothing was written
    std::string action;            ///< e.g. "registry-write", "service-start"
    std::uint64_t latency_us{0};
    bool target_absent{false}; ///< a start found no such service: try again on a timer
};

/// Changes endpoint state toward a rule's desired state. Takes only a target and
/// a desired state, so an implementation needs no Guardian rule or event types.
class IFixActions {
public:
    virtual ~IFixActions() = default;
    [[nodiscard]] virtual FixOutcome apply(const SparkSpec& target,
                                           const RuleAssertion& desired) noexcept = 0;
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
    /// detected. False = not stored, the caller retries. A stale generation
    /// returns true: the record is dropped.
    [[nodiscard]] virtual bool report(const std::string& rule_id, std::uint64_t generation,
                                      const GuardDrift& record, std::int64_t detected_wall_ns) = 0;
};

} // namespace yuzu::agent
