#pragma once

/// @file stream_revalidate.hpp
/// The neutral per-tick credential re-validation grace machine for held-open
/// streams (#7815). Extracted unchanged from `mcp_stream.hpp`, where it was
/// `mcp::RevalidateGrace`, so a surface that is not MCP can use it without
/// naming an MCP type (`mcp::RevalidateGrace` stays as an alias).
///
/// Invariants this header owns (governance: security-guardian / cpp-safety):
///   * Neutral: no MCP, REST, bus or sink type appears here. It is fed one
///     `auth::CredentialCheck` verdict per tick and answers with a wire-agnostic
///     `Outcome`; the caller owns the close frame and the audit row.
///   * No I/O and no mutex: the only inputs are the verdict and the injected
///     clock. A caller that shares one instance across threads must serialise
///     calls itself (each stream owns its own instance and ticks it from its one
///     provider thread).
///   * Fail CLOSED: an authoritative revocation closes at once, an unknown
///     verdict closes, and only an INDETERMINATE verdict rides a bounded grace.
///
/// Who may call: the held-open stream pumps (`McpStreamPump`, `McpPostPump`) and,
/// through `StreamAuthorityWatch`, the SSE execution streams.

#include <chrono>
#include <functional>
#include <optional>
#include <utility>

namespace yuzu::server::auth {
// Defined in <yuzu/server/auth.hpp>, whose underlying type is pinned there; an
// opaque forward declaration keeps this header off the auth header's include cost.
enum class CredentialCheck : int;
}  // namespace yuzu::server::auth

namespace yuzu::server::stream_revalidate {

/// Default grace for an INDETERMINATE verdict. The MCP surface sets the same value
/// from its own constant (`mcp::kMcpRevalidateGraceDefault`); a new surface names
/// the grace it wants rather than relying on this.
inline constexpr std::chrono::milliseconds kRevalidateGraceDefault{60000};

/// The per-tick credential re-validation grace state machine, extracted from McpStreamPump
/// (2f PR 3b) so the streamed-POST pump (McpPostPump) can share it byte-for-byte. Fed one
/// verdict per tick, it owns ALL of the grace/jitter/staleness state and decides whether the
/// stream continues or must close, and with which reason, WITHOUT touching the wire: the pump
/// owns `stream_->close` and the close frame, this owns only the policy.
///
/// The distinctions are load-bearing (Decision 15(c)/(i), CH-4, #2367):
///   * kRevoked       - authoritative revocation, an IMMEDIATE kill (no grace).
///   * kIndeterminate - the auth backend is unreachable (NOT a revocation): ride a bounded,
///                      per-stream-jittered grace window rather than cut every live stream at the
///                      same instant (the correlated-brownout mass-kill, ADR-0006).
///   * kValid         - the store was asked and answered: an authoritative confirmation.
///   * kValidStale    - a positive answer served from a cache of known max age (#2367): clamp the
///                      grace floor forward by at most one window so cache residency and the grace
///                      window can never ADD.
class RevalidateGrace {
public:
    struct Config {
        std::chrono::milliseconds grace = kRevalidateGraceDefault;
        std::chrono::milliseconds jitter_max{0};     ///< max extra per-stream grace, chosen once
        std::chrono::milliseconds max_staleness{0};  ///< #2367; 0 = answers always authoritative
    };

    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    /// What the pump must do after feeding a verdict.
    enum class Outcome {
        kContinue,                ///< stream lives (healthy, or riding a bounded grace window)
        kCloseCredentialRevoked,  ///< authoritative revocation - kill now
        kCloseAuthUnavailable,    ///< grace window expired, or an unknown verdict (fail closed)
    };

    /// `last_authoritative_ok_` seeds to now(): attach performed a fresh authoritative
    /// authentication before this exists, and seeding to the epoch would make the very first
    /// indeterminate tick compute an instantly-expired deadline.
    RevalidateGrace(Config cfg, Clock clock)
        : cfg_(std::move(cfg)), clock_(std::move(clock)), last_authoritative_ok_(now()) {}

    /// Feed one tick's verdict; updates grace state and returns the wire outcome.
    Outcome on_verdict(auth::CredentialCheck verdict);

private:
    std::chrono::steady_clock::time_point now() const {
        return clock_ ? clock_() : std::chrono::steady_clock::now();
    }
    /// Drop the current indeterminate-grace spell. Called from BOTH the kValid and kValidStale
    /// arms - a cache hit is as much a confirmation as a read-through (#2367); round-1's BLOCKING
    /// bug was exactly one arm clearing the deadline while the other left it armed.
    void clear_grace_deadline_() {
        grace_start_.reset();
        grace_deadline_.reset();
    }

    Config cfg_;
    Clock clock_;
    // When the credential was last confirmed AUTHORITATIVELY (store asked and answered), as
    // opposed to served from cache (#2367). The indeterminate grace deadline is measured from
    // HERE, so a stream cannot extend its life by riding cached answers then collecting a full
    // fresh window once they expire.
    std::chrono::steady_clock::time_point last_authoritative_ok_;
    // Where the current indeterminate spell's budget is measured from (the last authoritative
    // confirmation, NOT the moment the store first failed to answer).
    std::optional<std::chrono::steady_clock::time_point> grace_start_;
    // = grace_start_ + grace + a per-stream jitter chosen once when grace_start_ is set. Because
    // grace_start_ is backdated it can already be in the past when armed, so the expiry test runs
    // on the arming tick too.
    std::optional<std::chrono::steady_clock::time_point> grace_deadline_;
};

}  // namespace yuzu::server::stream_revalidate
