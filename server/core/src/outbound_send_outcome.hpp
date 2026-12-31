#pragma once

/// @file outbound_send_outcome.hpp
/// What one outbound send (made by the outbound transport, which arrives in the next PR) tells its
/// caller about the request's effect at the destination: the four-valued `SendOutcome` and the
/// closed set of `OutcomeReason`s, each of which implies exactly one outcome (`outcome_of`).
///
///  - `NotSent`: no byte of the request can have reached the peer. Reasons set before any client
///    exists, `LocalResourceUnavailable` (set outside classify: a guard that is not ready, before
///    any client exists, or a failed adopt on a ready guard, which happens inside the client's
///    connect loop after the socket exists and is refused: the guard puts its refusal socket under
///    the library's number, and if that `dup3` fails it shuts the library's socket down instead
///    (`ReleaseRecord::refusal_failed`), so no byte leaves in either case (after the shutdown the
///    connect can still complete, but the first send fails with EPIPE; observed on Linux 7.0); the
///    refusal works only on a ready guard, and the caller must build no client on a guard that is
///    not ready), `PreWriteError` (an allow-listed connect-class error while
///    the header writer never fired, spike-plan §0 C5) and `DeadlineDuringConnect` (that same
///    state at the end of the address loop, with the watchdog's cut, or an attempt whose header
///    writer found D reached and wrote nothing). A caller may retry a `NotSent` freely.
///  - `Ambiguous`: request bytes may have left; the effect is unknown.
///  - `EffectAssumed`: a 2xx status line was read after the whole request body was written, but the
///    response did not complete (§0 C6 / Q1), or its body was not identity-encoded.
///  - `Definite`: a complete response was received: a final status (200 or above; a 1xx is never
///    final), the headers, and a body within the cap that was read whole. A 2xx must also have an
///    identity body (else `EffectAssumed`); a non-2xx with an encoded body is still `Definite`,
///    its bytes dropped.
///
/// The reason goes to logs; only the outcome is a metric label (`kSendOutcomeLabels`, the seed of
/// `yuzu_server_outbound_send_outcomes_total{outcome}`).
///
/// No httplib here: the transport's header (next PR) will include this one for its result types.
/// The facts and `classify` that pick a reason after an httplib send are in
/// `outbound_send_classify.hpp`, which only the transport's .cpp (next PR) and the unit test are to
/// include.
///
/// Pure: no I/O.

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace yuzu::server::outbound {

/// Declaration order is the label order of `kSendOutcomeLabels`.
enum class SendOutcome : std::uint8_t { NotSent, Ambiguous, Definite, EffectAssumed };

/// The CLOSED `{outcome}` label set, indexed by `SendOutcome`. The metric seed pre-seeds all four.
inline constexpr std::array kSendOutcomeLabels{"not_sent", "ambiguous", "definite",
                                               "effect_assumed"};
static_assert(kSendOutcomeLabels.size() ==
              static_cast<std::size_t>(SendOutcome::EffectAssumed) + 1);

enum class OutcomeReason : std::uint8_t {
    // NotSent
    InvalidRequest,           ///< bad method, forbidden header, CR/LF/NUL, unparseable URL
    DestinationRefused,       ///< destination policy refused every address
    DestinationUnresolved,    ///< the name did not resolve
    DestinationResolverBusy,  ///< no resolver slot, or the network interfaces unreadable
    DeadlineBeforeConnect,    ///< D reached before any client was constructed
    LocalResourceUnavailable, ///< guard not ready, watchdog thread or adopt failed; no request byte
    PreWriteError,            ///< allow-listed error AND the header writer never fired (C5)
    DeadlineDuringConnect,    ///< PreWriteError cut by the watchdog; D at the header writer
    // Ambiguous
    FinalBeforeBody,        ///< 2xx before any body byte left (§0 K.1, K.4)
    FinalMidBody,           ///< 2xx before the body was fully written and acknowledged (K.1, K.4)
    FinalAckUnsampled,      ///< 2xx, body handed, no ack sample taken
    ReconnectRefused,       ///< M4: a second connect after the header writer fired was refused
    DeadlineExceeded,       ///< deadline or watchdog cut, no 2xx status read
    ErrorAfterHeaderWriter, ///< allow-listed error, but a request byte may have left
    ErrorNotAllowListed,    ///< Read, Write, Canceled, Unknown, ... (any writer state)
    ExceptionDuringSend,    ///< exception caught at the attempt boundary after a client existed
    // EffectAssumed (Q1 / C6: failure after a 2xx status line with the body fully written)
    SuccessOverCap,
    SuccessTruncated,
    SuccessBodyReadFailed,
    SuccessDeadline,
    SuccessBodyEncoded,
    // Definite
    Complete,
    kCount ///< sentinel, never a result
};

inline constexpr std::size_t kOutcomeReasonCount = static_cast<std::size_t>(OutcomeReason::kCount);

/// EVERY reason returns from its own case, no `default`, so a new reason without a mapping warns
/// under -Wswitch. `kCount` (or any out-of-range value) is `Ambiguous`: the safe direction.
[[nodiscard]] constexpr SendOutcome outcome_of(OutcomeReason r) noexcept {
    using R = OutcomeReason;
    switch (r) {
    case R::InvalidRequest:
    case R::DestinationRefused:
    case R::DestinationUnresolved:
    case R::DestinationResolverBusy:
    case R::DeadlineBeforeConnect:
    case R::LocalResourceUnavailable:
    case R::PreWriteError:
    case R::DeadlineDuringConnect:
        return SendOutcome::NotSent;
    case R::FinalBeforeBody:
    case R::FinalMidBody:
    case R::FinalAckUnsampled:
    case R::ReconnectRefused:
    case R::DeadlineExceeded:
    case R::ErrorAfterHeaderWriter:
    case R::ErrorNotAllowListed:
    case R::ExceptionDuringSend:
        return SendOutcome::Ambiguous;
    case R::SuccessOverCap:
    case R::SuccessTruncated:
    case R::SuccessBodyReadFailed:
    case R::SuccessDeadline:
    case R::SuccessBodyEncoded:
        return SendOutcome::EffectAssumed;
    case R::Complete:
        return SendOutcome::Definite;
    case R::kCount:
        break;
    }
    return SendOutcome::Ambiguous;
}

/// snake_case log name of a reason; "unknown" for `kCount` (not a reason, never logged as one).
[[nodiscard]] constexpr std::string_view reason_name(OutcomeReason r) noexcept {
    using R = OutcomeReason;
    switch (r) {
    case R::InvalidRequest:
        return "invalid_request";
    case R::DestinationRefused:
        return "destination_refused";
    case R::DestinationUnresolved:
        return "destination_unresolved";
    case R::DestinationResolverBusy:
        return "destination_resolver_busy";
    case R::DeadlineBeforeConnect:
        return "deadline_before_connect";
    case R::LocalResourceUnavailable:
        return "local_resource_unavailable";
    case R::PreWriteError:
        return "pre_write_error";
    case R::DeadlineDuringConnect:
        return "deadline_during_connect";
    case R::FinalBeforeBody:
        return "final_before_body";
    case R::FinalMidBody:
        return "final_mid_body";
    case R::FinalAckUnsampled:
        return "final_ack_unsampled";
    case R::ReconnectRefused:
        return "reconnect_refused";
    case R::DeadlineExceeded:
        return "deadline_exceeded";
    case R::ErrorAfterHeaderWriter:
        return "error_after_header_writer";
    case R::ErrorNotAllowListed:
        return "error_not_allow_listed";
    case R::ExceptionDuringSend:
        return "exception_during_send";
    case R::SuccessOverCap:
        return "success_over_cap";
    case R::SuccessTruncated:
        return "success_truncated";
    case R::SuccessBodyReadFailed:
        return "success_body_read_failed";
    case R::SuccessDeadline:
        return "success_deadline";
    case R::SuccessBodyEncoded:
        return "success_body_encoded";
    case R::Complete:
        return "complete";
    case R::kCount:
        break;
    }
    return "unknown";
}

/// Reasons the transport (next PR) will set itself, never `classify` (spec d2.1 A-NN11): the
/// pre-client reasons, `ExceptionDuringSend` (no facts exist after a throw) and
/// `DeadlineDuringConnect` (a relabel of the last attempt's `PreWriteError` when the loop ends,
/// A-NN1, or an attempt whose header writer found D reached). `classify` returns every other
/// reason, `PreWriteError` included; the unit test's exhaustive walk checks both halves.
[[nodiscard]] constexpr bool set_outside_classify(OutcomeReason r) noexcept {
    using R = OutcomeReason;
    switch (r) {
    case R::InvalidRequest:
    case R::DestinationRefused:
    case R::DestinationUnresolved:
    case R::DestinationResolverBusy:
    case R::DeadlineBeforeConnect:
    case R::LocalResourceUnavailable:
    case R::ExceptionDuringSend:
    case R::DeadlineDuringConnect:
        return true;
    default:
        return false;
    }
}

// ---- The reason -> outcome map, pinned (A-NS7b).
static_assert(outcome_of(OutcomeReason::InvalidRequest) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::DestinationRefused) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::DestinationUnresolved) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::DestinationResolverBusy) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::DeadlineBeforeConnect) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::LocalResourceUnavailable) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::PreWriteError) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::DeadlineDuringConnect) == SendOutcome::NotSent);
static_assert(outcome_of(OutcomeReason::FinalBeforeBody) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::FinalMidBody) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::FinalAckUnsampled) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::ReconnectRefused) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::DeadlineExceeded) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::ErrorAfterHeaderWriter) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::ErrorNotAllowListed) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::ExceptionDuringSend) == SendOutcome::Ambiguous);
static_assert(outcome_of(OutcomeReason::SuccessOverCap) == SendOutcome::EffectAssumed);
static_assert(outcome_of(OutcomeReason::SuccessTruncated) == SendOutcome::EffectAssumed);
static_assert(outcome_of(OutcomeReason::SuccessBodyReadFailed) == SendOutcome::EffectAssumed);
static_assert(outcome_of(OutcomeReason::SuccessDeadline) == SendOutcome::EffectAssumed);
static_assert(outcome_of(OutcomeReason::SuccessBodyEncoded) == SendOutcome::EffectAssumed);
static_assert(outcome_of(OutcomeReason::Complete) == SendOutcome::Definite);
static_assert(outcome_of(OutcomeReason::kCount) == SendOutcome::Ambiguous);

namespace detail {
/// NotSent reachability (A-NN11): a reason is NotSent iff it is set before any client exists, or
/// is `PreWriteError` / `DeadlineDuringConnect` (header writer never fired, allow-listed error).
/// Of the NotSent reasons only `PreWriteError` comes from `classify`.
[[nodiscard]] constexpr bool not_sent_reachability_holds() noexcept {
    using R = OutcomeReason;
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i) {
        const auto r = static_cast<R>(i);
        const bool pre_client = r == R::InvalidRequest || r == R::DestinationRefused ||
                                r == R::DestinationUnresolved || r == R::DestinationResolverBusy ||
                                r == R::DeadlineBeforeConnect || r == R::LocalResourceUnavailable;
        const bool writer_never_fired = r == R::PreWriteError || r == R::DeadlineDuringConnect;
        if ((outcome_of(r) == SendOutcome::NotSent) != (pre_client || writer_never_fired))
            return false;
        if (outcome_of(r) == SendOutcome::NotSent && !set_outside_classify(r) &&
            r != R::PreWriteError)
            return false;
    }
    return !set_outside_classify(R::PreWriteError);
}

[[nodiscard]] constexpr bool every_reason_named() noexcept {
    for (std::size_t i = 0; i < kOutcomeReasonCount; ++i)
        if (reason_name(static_cast<OutcomeReason>(i)) == "unknown")
            return false;
    return true;
}
} // namespace detail

static_assert(detail::not_sent_reachability_holds());
static_assert(detail::every_reason_named());

} // namespace yuzu::server::outbound
