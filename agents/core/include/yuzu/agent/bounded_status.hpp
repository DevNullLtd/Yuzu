#pragma once

/**
 * bounded_status.hpp -- how a bounded OS call made by agent-core ended, and the ONE mapping of
 * that outcome onto the plugin result seam. Types only and thread-free, so a plugin may include
 * it. The driver that produces these (bounded_single_flight.hpp) is for agent-core.
 */

#include <string>
#include <string_view>

#include <yuzu/plugin.hpp>

namespace yuzu::agent {

enum class BoundedStatus {
    Completed, ///< the call returned within the deadline (it may still report an OS error)
    TimedOut,  ///< no answer: the deadline was hit, the budget was already spent, or the call threw
               ///< (BoundedFlight::threw tells the last one apart)
    Busy,      ///< another call is in flight and healthy; none was started by this call
    Abandoned, ///< an earlier call hit its deadline and its worker is still blocked; none started
    Rejected,  ///< the outstanding-call ceiling refused, or setup failed: the worker never ran
};

/// The cause token a result row or provenance string carries; empty for Completed.
[[nodiscard]] constexpr std::string_view bounded_cause(BoundedStatus s) noexcept {
    switch (s) {
    case BoundedStatus::Completed:
        return {};
    case BoundedStatus::TimedOut:
    case BoundedStatus::Rejected:
        return "deadline_exceeded";
    case BoundedStatus::Busy:
        return "call_in_progress";
    case BoundedStatus::Abandoned:
        return "abandoned_call_pending";
    }
    return "deadline_exceeded"; // an unlisted status fails closed
}

/// True when `test` holds for any token of `provenance`, a comma-separated list (the form
/// ConstraintAccumulator::reason() writes; one token is a list of one).
template <typename Test>
[[nodiscard]] constexpr bool any_provenance_token(std::string_view provenance, Test test) noexcept {
    for (;;) {
        const auto comma = provenance.find(',');
        if (test(provenance.substr(0, comma)))
            return true;
        if (comma == std::string_view::npos)
            return false;
        provenance.remove_prefix(comma + 1);
    }
}

/// True when any token of `provenance` ends in ':' and one of the cause tokens above: what
/// forward_bounded_failure writes. A bare cause, a cause that is not a token's last segment and a
/// token that merely ends in a cause (`wmi_deadline_exceeded`) are not.
[[nodiscard]] constexpr bool carries_bounded_cause(std::string_view provenance) noexcept {
    return any_provenance_token(provenance, [](std::string_view token) {
        for (const BoundedStatus s :
             {BoundedStatus::TimedOut, BoundedStatus::Busy, BoundedStatus::Abandoned}) {
            const std::string_view cause = bounded_cause(s);
            if (token.size() > cause.size() && token.ends_with(cause) &&
                token[token.size() - cause.size() - 1] == ':')
                return true;
        }
        return false;
    });
}

/// Reports a call that did not complete as CONSTRAINED + PARTIAL, provenance
/// `<source_prefix>:<cause>`. Returns true when a status was set.
inline bool forward_bounded_failure(yuzu::CommandContext& ctx, BoundedStatus status,
                                    std::string_view source_prefix) {
    if (status == BoundedStatus::Completed)
        return false;
    std::string provenance{source_prefix};
    provenance += ':';
    provenance += bounded_cause(status);
    ctx.set_result_status(YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                          provenance);
    return true;
}

} // namespace yuzu::agent
