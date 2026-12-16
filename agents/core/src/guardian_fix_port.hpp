#pragma once

/**
 * guardian_fix_port.hpp - IFixPort over GuardianSparkRuntime.
 *
 * Holds the runtime weakly: the runtime holds the fix observer, which holds the
 * coordinator's state, which holds this port.
 */

#include "guardian_fix_types.hpp"
#include "guardian_spark_runtime.hpp"

#include <memory>

namespace yuzu::agent {

class RuntimeFixPort final : public IFixPort {
public:
    explicit RuntimeFixPort(std::weak_ptr<GuardianSparkRuntime> runtime)
        : runtime_(std::move(runtime)) {}

    [[nodiscard]] bool still_current(const std::string& rule_id,
                                     std::uint64_t generation) const override {
        const auto rt = runtime_.lock();
        return rt && rt->still_current(rule_id, generation);
    }
    void mark_fixed(const std::string& rule_id, std::uint64_t generation) override {
        if (const auto rt = runtime_.lock())
            rt->mark_fixed(rule_id, generation);
    }
    void restate(const std::string& rule_id, std::uint64_t generation) override {
        if (const auto rt = runtime_.lock())
            rt->forget_sent_verdict(rule_id, generation);
    }
    void request_recheck(const std::string& key) override {
        // Convergence, not Event: the coordinator decides whether a recheck may write.
        if (const auto rt = runtime_.lock())
            rt->evaluate_key(key, EvalReason::Convergence);
    }
    [[nodiscard]] bool report(const std::string& rule_id, std::uint64_t generation,
                              const GuardDrift& record, std::int64_t detected_wall_ns) override {
        const auto rt = runtime_.lock();
        return !rt || rt->report_fix(rule_id, generation, record, detected_wall_ns);
    }

    [[nodiscard]] bool report_stalled(const std::string& rule_id,
                                      std::uint64_t generation) override {
        const auto rt = runtime_.lock();
        return !rt || rt->report_fix_stalled(rule_id, generation);
    }

private:
    std::weak_ptr<GuardianSparkRuntime> runtime_;
};

} // namespace yuzu::agent
