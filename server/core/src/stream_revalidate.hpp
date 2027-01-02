#pragma once

/// @file stream_revalidate.hpp
/// Neutral per-tick authority state machines for held-open streams (#7815): the
/// credential re-validation grace machine (`RevalidateGrace`, extracted unchanged from
/// `mcp_stream.hpp`, where it was `mcp::RevalidateGrace`, so a surface that is not MCP can use
/// it without naming an MCP type; `mcp::RevalidateGrace` stays as an alias) and the SSE
/// execution streams' `StreamAuthorityWatch`, built on it.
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
/// Who may call: the held-open stream pumps (`McpStreamPump`, `McpPostPump`) call
/// `RevalidateGrace`; the SSE execution stream providers call `StreamAuthorityWatch`, which
/// wraps one `RevalidateGrace` and adds the recheck cadence, the scope comparison and the
/// lifetime cap (#7815). Neither class is thread safe: one instance per stream, driven from the
/// stream's own provider thread.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace yuzu::server::auth {
// Defined in <yuzu/server/auth_types.hpp>, whose underlying type is pinned there; an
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

    /// The last confirmation was older than the clock says: move it back to `at` (never forward),
    /// so the next indeterminate spell is measured from there. A spell already armed keeps its
    /// deadline.
    void confirmed_no_later_than(std::chrono::steady_clock::time_point at) {
        last_authoritative_ok_ = std::min(last_authoritative_ok_, at);
    }

    /// When the current indeterminate spell's budget runs out, if one is armed. A caller that
    /// ticks less often than its grace can judge the deadline between ticks with the same
    /// strictly-after comparison `on_verdict` uses.
    [[nodiscard]] std::optional<std::chrono::steady_clock::time_point> grace_deadline() const {
        return grace_deadline_;
    }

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

// ── StreamAuthorityWatch (#7815) ────────────────────────────────────────────

/// The cadence of the SSE execution streams' authority recheck. Fixed constants, not
/// operator flags (#7815 ruling): the revocation bound documented for operators is derived
/// from them. A new value is a code change with its own review.
///
/// Recheck interval, before jitter. Each interval adds a uniform extra in
/// `[0, kStreamRecheckJitterMax]`, so streams attached together do not recheck together.
inline constexpr std::chrono::milliseconds kStreamRecheckTick{10000};
inline constexpr std::chrono::milliseconds kStreamRecheckJitterMax{2000};
/// How long a stream survives an INDETERMINATE recheck (an auth, RBAC, group or tag store
/// that cannot answer), measured from the last authoritative confirmation.
inline constexpr std::chrono::milliseconds kStreamRecheckGrace{30000};
/// Extra per-stream grace, chosen once per outage spell, so a store brownout does not close
/// every stream at the same instant.
inline constexpr std::chrono::milliseconds kStreamRecheckGraceJitterMax{5000};
/// Maximum lifetime of one stream. These streams never end on their own when the execution
/// completes, so this bounds the worker and the lease a connected client can hold.
inline constexpr std::chrono::minutes kStreamMaxLifetime{30};
/// Each stream's lifetime is shortened by a uniform amount up to this (never more than a tenth of
/// the lifetime), so streams attached together do not all renew together. It only shortens: no
/// stream outlives `kStreamMaxLifetime`.
inline constexpr std::chrono::minutes kStreamLifetimeJitterMax{3};

/// A fleet-read scope. The same type as `authz::VisibleSet` (pinned by a test): `nullopt` is
/// unfiltered, a present set is a filter, and a present EMPTY set is deny-all. Declared here
/// so this header stays free of the authorization headers.
using ScopeSet = std::optional<std::unordered_set<std::string>>;

/// What the fleet-read gate answered for ONE scope on a recheck.
enum class ScopeAnswer : std::uint8_t {
    kAdmitted,           ///< admitted; `ScopeRead::scope` is the scope it composed
    kForbidden,          ///< a definitive deny (403) or a refused unauthenticated read
    kDegraded,           ///< the gate could not decide (a store was unreadable): NOT a deny
    kInvariantViolated,  ///< the gate refused an admit it must never grant
};

struct ScopeRead {
    /// Defaults to the answer that rides a bounded grace and never widens.
    ScopeAnswer answer = ScopeAnswer::kDegraded;
    ScopeSet scope;  ///< meaningful only for kAdmitted
    /// kAdmitted only: a narrowed admit composed while the RBAC enforcement view was stale. Equal
    /// to the attach-time scope it confirms the stream; different, it is not acted on and rides the
    /// grace like `kDegraded` (it may only be narrow because the view is stale).
    bool stale_view = false;
};

/// One fleet-read pair a stream is admitted on. `StreamRecheck::scopes[i]` answers `targets[i]`.
/// The two execution routes use one (`Execution:Read`); the legacy `/events` stream uses two
/// (`Response:Read`, then `Execution:Read`).
struct ScopeTarget {
    std::string securable;
    std::string operation;
};

/// One recheck's whole answer: the credential verdict and one `ScopeRead` per attach-time
/// scope, in the same order. `scopes` is consulted only when the credential is valid.
///
/// The default-constructed value is INDETERMINATE (the answer that rides a bounded grace and
/// never widens). It is defined out of line because this header sees `CredentialCheck` only as
/// an opaque forward declaration, and a zero-initialised member would read as `kValid`.
struct StreamRecheck {
    StreamRecheck();
    StreamRecheck(auth::CredentialCheck credential_in, std::vector<ScopeRead> scopes_in);

    auth::CredentialCheck credential;
    std::vector<ScopeRead> scopes;
    /// How long ago the database confirmed the credential verdict; zero for a fresh read.
    std::chrono::milliseconds confirmation_age{0};
    /// Which credential answered (`stream_attach::credential_id`); empty when no session was read.
    std::string credential_id{};
    /// Engaged when a session cookie on the request could not be read, with the age of the
    /// database confirmation behind that: another credential may then be answering for it.
    std::optional<std::chrono::milliseconds> unread_cookie_age{};
};

/// The closed set of reasons a server-initiated close names on the wire (the final frame's
/// `reason`: a `stream-closed` frame, or a `stream-renew` frame for `kAuthUnavailable` and
/// `kLifetimeExpired`) and in the close counter's label.
enum class StreamCloseReason : std::uint8_t {
    kCredentialRevoked,
    kAuthorityChanged,
    kAuthUnavailable,
    kLifetimeExpired,
};

/// The finer cause carried in the audit row's detail. Never on the wire.
enum class StreamCloseCause : std::uint8_t {
    kNone,
    kCredentialRevoked,
    kScopeShrunk,
    kScopeGrew,
    kForbidden,
    kDegradedGraceExpired,
    kInvariant,
    kLifetime,
};

/// Wire/label text for a reason (`credential_revoked`, `authority_changed`,
/// `auth_unavailable`, `lifetime_expired`) and for a cause (`credential_revoked`,
/// `scope_shrunk`, `scope_grew`, `forbidden`, `degraded_grace_expired`, `invariant`,
/// `lifetime`; `none` for kNone). Both are total over their enums.
[[nodiscard]] const char* close_reason_text(StreamCloseReason reason) noexcept;
[[nodiscard]] const char* close_cause_text(StreamCloseCause cause) noexcept;

/// How `now` differs from `attach`, for two scopes both read as admitted: kNone when equal,
/// kScopeShrunk when `now` lacks anything `attach` had (including a filter replacing
/// unfiltered), otherwise kScopeGrew. Pure.
[[nodiscard]] StreamCloseCause classify_scope_change(const ScopeSet& attach,
                                                     const ScopeSet& now);

/// The per-stream authority state machine for the SSE execution streams (#7815): when to
/// recheck, what a recheck result means, and when the stream must end.
///
/// A stream lives only while a fresh request carrying the same credential would be admitted
/// as the same principal with the same fleet-read scope(s), and never past its lifetime. The
/// watch decides that from three inputs it is given: the injected clock, the recheck
/// callable's answer, and the scopes captured at attach. It does NO I/O of its own, takes no
/// mutex and starts no thread: the route's provider calls `on_pass()` on its own worker, with
/// the sink mutex released, and the recheck callable is the only thing that touches a store.
/// One instance belongs to one provider; it is not thread safe.
///
/// Fail closed: a definitive revocation or a changed scope closes at once; an unreadable store
/// (credential `kIndeterminate`, or a scope read `kDegraded`) rides one bounded grace window
/// (`RevalidateGrace`) during which the stream keeps its attach-time scope and never widens,
/// then closes `kAuthUnavailable` (the window is judged on every pass, not only on rechecks, so
/// it closes no later than grace plus jitter after the last confirmation, plus however long the
/// pass itself is held up); a recheck that throws counts as unreadable; a recheck that
/// answers a different number of scopes than were captured closes `kAuthorityChanged`.
///
/// Once it has decided to close, every later `on_pass()` returns the same decision without
/// running the recheck again.
class StreamAuthorityWatch {
public:
    using Clock = RevalidateGrace::Clock;
    using RecheckFn = std::function<StreamRecheck()>;

    struct Config {
        std::chrono::milliseconds tick = kStreamRecheckTick;
        std::chrono::milliseconds tick_jitter_max = kStreamRecheckJitterMax;
        std::chrono::milliseconds grace = kStreamRecheckGrace;
        std::chrono::milliseconds grace_jitter_max = kStreamRecheckGraceJitterMax;
        std::chrono::milliseconds lifetime = kStreamMaxLifetime;
        std::chrono::milliseconds lifetime_jitter_max = kStreamLifetimeJitterMax;
    };

    enum class Action : std::uint8_t { kContinue, kClose };

    struct Decision {
        Action action = Action::kContinue;
        StreamCloseReason reason = StreamCloseReason::kAuthUnavailable;  ///< meaningful on kClose
        StreamCloseCause cause = StreamCloseCause::kNone;                ///< meaningful on kClose
    };

    /// `principal` and `attach_scopes` are the identity and the scope(s) the stream was
    /// admitted with (`attach_scopes[i]` is compared with `StreamRecheck::scopes[i]`). The
    /// first recheck is due one jittered tick after construction, and the lifetime runs from
    /// construction, both on `clock`.
    StreamAuthorityWatch(std::string principal, std::vector<ScopeSet> attach_scopes, Config cfg,
                         Clock clock, RecheckFn recheck);

    /// One provider pass. Runs the recheck only when it is due, never more than once per pass.
    /// The next one is due a jittered tick after this one RETURNS.
    [[nodiscard]] Decision on_pass();

    /// How long the provider may wait before it must call `on_pass()` again: `cap`, shortened
    /// to the time left until the next recheck, the lifetime deadline or (during an unreadable
    /// spell) the grace deadline, rounded up to whole milliseconds, never negative. Read it with
    /// the same lock the wait uses.
    [[nodiscard]] std::chrono::milliseconds wait_hint(std::chrono::milliseconds cap) const;

    /// Asked between the frames of one batch: true when a recheck or the grace deadline is due, so
    /// the provider should stop writing and come back to `on_pass()` (a slow reader must not
    /// postpone the close). Same thread as `on_pass()`.
    [[nodiscard]] bool authority_due() const {
        const auto t = now();
        return t >= next_check_ || grace_expired(t);
    }
    /// `authority_due()`, or the lifetime has been reached.
    [[nodiscard]] bool due() const { return authority_due() || now() >= lifetime_deadline_; }

    [[nodiscard]] bool closed() const noexcept { return closed_.has_value(); }
    [[nodiscard]] const std::string& principal() const noexcept { return principal_; }

private:
    using TimePoint = std::chrono::steady_clock::time_point;

    [[nodiscard]] TimePoint now() const { return clock_ ? clock_() : TimePoint::clock::now(); }
    /// An unreadable spell's budget is spent (strictly after its deadline).
    [[nodiscard]] bool grace_expired(TimePoint t) const {
        const auto deadline = grace_.grace_deadline();
        return deadline && t > *deadline;
    }
    [[nodiscard]] TimePoint next_interval_after(TimePoint t) const;
    /// Judge one recheck answer. kContinue, or the close it demands.
    [[nodiscard]] Decision judge(const StreamRecheck& answer, TimePoint asked_at);
    Decision close(StreamCloseReason reason, StreamCloseCause cause);

    std::string principal_;
    std::vector<ScopeSet> attach_scopes_;
    Config cfg_;
    Clock clock_;
    RecheckFn recheck_;
    RevalidateGrace grace_;
    TimePoint lifetime_deadline_;
    TimePoint next_check_;
    std::optional<Decision> closed_;
};

}  // namespace yuzu::server::stream_revalidate
