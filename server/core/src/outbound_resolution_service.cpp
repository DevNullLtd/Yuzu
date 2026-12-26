#include "outbound_resolution_service.hpp"

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule
#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <array>
#include <optional>
#include <utility>

#include "outbound_audit_reconciler.hpp" // build_outcome_row: the one owed-row builder
#include "outbound_request_store.hpp"
#include "outbound_url_policy.hpp" // url_has_control_bytes: the one C0/DEL rule
#include "web_utils.hpp"           // audit_token

namespace yuzu::server::outbound {

namespace {

constexpr std::array<std::string_view, 4> kActionLabels = {"cancel", "delivered", "send_again",
                                                           "abandon"};
constexpr std::array<std::string_view, 4> kResultLabels = {"applied", "repeat", "refused",
                                                           "failed"};

/// The shape of a uuid in text: 8-4-4-4-12 hex digits.
bool looks_like_uuid(std::string_view text) {
    if (text.size() != 36)
        return false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-')
                return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

/// No control byte and well-formed UTF-8.
bool clean_text(std::string_view s) noexcept {
    if (url_has_control_bytes(s))
        return false;
    for (std::size_t i = 0; i < s.size();) {
        if (static_cast<unsigned char>(s[i]) < 0x80) {
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
        if (len == 0)
            return false;
        i += len;
    }
    return true;
}

/// `text` cut to at most `max` bytes, never inside a UTF-8 sequence.
std::string clip_utf8(std::string text, std::size_t max) {
    if (text.size() <= max)
        return text;
    std::size_t cut = max;
    while (cut > 0 && (static_cast<unsigned char>(text[cut]) & 0xC0U) == 0x80U)
        --cut;
    text.resize(cut);
    return text;
}

} // namespace

bool valid_note(std::string_view note) noexcept {
    return note.size() <= kMaxNoteBytes && clean_text(note);
}

bool valid_external_ref(std::string_view ref) noexcept {
    return !ref.empty() && ref.size() <= kMaxExternalRefBytes && clean_text(ref);
}

// --- the store backend ---------------------------------------------------------------------------

bool StoreResolutionBackend::open() const {
    return requests_.is_open();
}
ResolutionBackend::Result<RequestHead> StoreResolutionBackend::head_of(std::string_view id) const {
    return requests_.head_of(id);
}
ResolutionBackend::Result<RequestRecord> StoreResolutionBackend::record_of(std::string_view id) const {
    return requests_.get(id, false);
}
ResolutionBackend::Result<bool> StoreResolutionBackend::mark_audit_written(std::string_view id,
                                                                           std::int32_t attempt_no) {
    return requests_.mark_audit_written(id, attempt_no);
}
ResolutionBackend::Result<TransitionOutcome> StoreResolutionBackend::cancel(std::string_view id) {
    return requests_.cancel(id);
}
ResolutionBackend::Result<TransitionOutcome>
StoreResolutionBackend::resolve_delivered(std::string_view id, std::int32_t attempt_no,
                                          std::string_view ref) {
    return requests_.resolve_delivered(id, attempt_no, ref);
}
ResolutionBackend::Result<TransitionOutcome>
StoreResolutionBackend::resolve_send_again(std::string_view id, std::int32_t attempt_no,
                                           std::chrono::seconds ttl) {
    return requests_.resolve_send_again(id, attempt_no, ttl);
}
ResolutionBackend::Result<TransitionOutcome>
StoreResolutionBackend::resolve_abandon(std::string_view id, std::int32_t attempt_no) {
    return requests_.resolve_abandon(id, attempt_no);
}

// --- the service ---------------------------------------------------------------------------------

/// What one validated action asks for.
struct ResolutionService::Plan {
    enum class Kind : std::uint8_t { Cancel, Delivered, SendAgain, Abandon };
    Kind kind = Kind::Cancel;
    std::string id;
    std::int32_t expected_attempt_no = 0; ///< unused for a cancel
    std::string ref;                      ///< delivered only; empty when none
    std::string note;                     ///< empty when none

    [[nodiscard]] std::string_view action_label() const noexcept {
        return kActionLabels[static_cast<std::size_t>(kind)];
    }
    [[nodiscard]] std::string_view audit_action() const noexcept {
        return kind == Kind::Cancel ? kCancelAuditAction : kResolveAuditAction;
    }
};

ResolutionService::ResolutionService(ResolutionBackend& backend, SubmitAuditSink audit)
    : backend_(backend), audit_(std::move(audit)) {}

void ResolutionService::set_metrics(yuzu::MetricsRegistry* metrics) {
    metrics_ = metrics;
    if (metrics_ == nullptr)
        return;
    metrics_->describe(std::string{kOperatorActionsMetric},
                       "Operator actions on outbound requests, by action and result (applied, "
                       "repeat: nothing changed, refused: the request was not in a state the "
                       "action works on, failed: the store or audit record was unavailable)",
                       "counter");
    metrics_->describe(std::string{kResolutionAuditFailuresMetric},
                       "Outcome audit rows of operator actions that could not be stored after "
                       "the change committed, by audit action",
                       "counter");
    for (const auto action : kActionLabels) {
        for (const auto result : kResultLabels)
            metrics_->counter(std::string{kOperatorActionsMetric},
                              {{"action", std::string{action}}, {"result", std::string{result}}});
    }
    for (const auto action : {kCancelAuditAction, kResolveAuditAction})
        metrics_->counter(std::string{kResolutionAuditFailuresMetric},
                          {{"action", std::string{action}}});
}

void ResolutionService::count(std::string_view action, std::string_view result) const {
    if (metrics_ == nullptr)
        return;
    metrics_->counter(std::string{kOperatorActionsMetric},
                      {{"action", std::string{action}}, {"result", std::string{result}}})
        .increment();
}

ResolutionService::Result<ResolutionResult>
ResolutionService::cancel(const Actor& actor, std::string_view id,
                          const std::optional<std::string>& note) {
    if (actor.principal.empty() || !looks_like_uuid(id) || (note && !valid_note(*note))) {
        count("cancel", "refused");
        return std::unexpected(ResolutionFailure{ResolutionError::BadRequest, std::nullopt});
    }
    Plan plan;
    plan.kind = Plan::Kind::Cancel;
    plan.id = std::string{id};
    if (note)
        plan.note = *note;
    return run(actor, plan);
}

ResolutionService::Result<ResolutionResult>
ResolutionService::resolve(const Actor& actor, const ResolveCommand& command) {
    Plan plan;
    switch (command.action) {
    case ResolveAction::Delivered:
        plan.kind = Plan::Kind::Delivered;
        break;
    case ResolveAction::SendAgain:
        plan.kind = Plan::Kind::SendAgain;
        break;
    case ResolveAction::Abandon:
        plan.kind = Plan::Kind::Abandon;
        break;
    case ResolveAction::kCount:
        count("abandon", "refused");
        return std::unexpected(ResolutionFailure{ResolutionError::BadRequest, std::nullopt});
    }
    // A reference belongs to a delivery only; an empty one is refused rather than read as "none".
    const bool ref_bad =
        command.external_ref && (plan.kind != Plan::Kind::Delivered ||
                                 !valid_external_ref(*command.external_ref));
    if (actor.principal.empty() || !looks_like_uuid(command.id) ||
        command.expected_attempt_no < 0 || ref_bad ||
        (command.note && !valid_note(*command.note))) {
        count(plan.action_label(), "refused");
        return std::unexpected(ResolutionFailure{ResolutionError::BadRequest, std::nullopt});
    }
    if (plan.kind == Plan::Kind::SendAgain && !command.confirm_duplicate_risk) {
        count(plan.action_label(), "refused");
        return std::unexpected(
            ResolutionFailure{ResolutionError::DuplicateRiskUnconfirmed, std::nullopt});
    }
    plan.id = command.id;
    plan.expected_attempt_no = command.expected_attempt_no;
    if (command.external_ref)
        plan.ref = *command.external_ref;
    if (command.note)
        plan.note = *command.note;
    return run(actor, plan);
}

ResolutionService::Result<ResolutionResult> ResolutionService::run(const Actor& actor,
                                                                   const Plan& plan) {
    using Kind = Plan::Kind;
    const auto label = plan.action_label();
    const auto fail = [&](ResolutionError error, std::optional<RequestState> current,
                          const char* result) -> Result<ResolutionResult> {
        count(label, result);
        return std::unexpected(ResolutionFailure{error, current});
    };

    if (!backend_.open())
        return fail(ResolutionError::Unavailable, std::nullopt, "failed");

    // Is `head` the end state this action produces, with the attempt the caller saw?
    const auto is_repeat = [&](const RequestHead& head) {
        const auto reason_is = [&](std::string_view want) {
            return head.outcome_reason && *head.outcome_reason == want;
        };
        switch (plan.kind) {
        case Kind::Cancel:
            return head.state == RequestState::Cancelled && reason_is(reason::kOperatorCancelled);
        case Kind::Delivered:
            return head.state == RequestState::Delivered &&
                   reason_is(reason::kOperatorDelivered) &&
                   head.attempt_no == plan.expected_attempt_no;
        case Kind::SendAgain:
            return head.state == RequestState::Pending && reason_is(reason::kOperatorResend) &&
                   head.attempt_no == plan.expected_attempt_no;
        case Kind::Abandon:
            return head.state == RequestState::Abandoned &&
                   reason_is(reason::kOperatorAbandoned) &&
                   head.attempt_no == plan.expected_attempt_no;
        }
        return false;
    };
    const auto repeat_result = [&](const RequestHead& head) -> Result<ResolutionResult> {
        count(label, "repeat");
        ResolutionResult result;
        result.request_id = plan.id;
        result.state = head.state;
        result.generation = head.generation;
        result.repeat = true;
        return result;
    };
    const auto read_failure = [&](RequestError error) -> Result<ResolutionResult> {
        if (error == RequestError::NotFound)
            return fail(ResolutionError::NotFound, std::nullopt, "refused");
        return fail(ResolutionError::Unavailable, std::nullopt, "failed");
    };

    const auto head = backend_.head_of(plan.id);
    if (!head)
        return read_failure(head.error());
    if (is_repeat(*head))
        return repeat_result(*head);

    // Audit first. The principal and correlation id pass `audit_token` (CWE-117); the note is one
    // audit token, already clean text of at most kMaxNoteBytes. The reference is never shown.
    const std::string principal =
        clip_utf8(audit_token(actor.principal), kMaxAuditPrincipalBytes);
    const std::string correlation = audit_token(actor.correlation_id);
    std::string base = "request=" + plan.id + " action=" + std::string{label} +
                       " surface=" + surface_name(actor.surface) +
                       " from=" + std::string{state_name(head->state)} +
                       " attempt_no=" + std::to_string(head->attempt_no);
    if (actor.token_id)
        base += " token=" + audit_token(*actor.token_id);
    if (actor.approval_id)
        base += " approval=" + audit_token(*actor.approval_id);
    if (plan.kind == Kind::Delivered)
        base += plan.ref.empty() ? " ref_set=false"
                                 : " ref_set=true ref_len=" + std::to_string(plan.ref.size());
    if (!plan.note.empty())
        base += " note=" + audit_token(plan.note);
    const std::string audit_action{plan.audit_action()};
    const auto write = [&](const char* result, const std::string& more) {
        if (!audit_)
            return false;
        try {
            return audit_({principal, correlation, audit_action, result, plan.id, base + more,
                           actor.attribution});
        } catch (...) {
            spdlog::warn("outbound_resolution: the audit sink threw");
            return false;
        }
    };
    if (!write("attempted", std::string{}))
        return fail(ResolutionError::Unavailable, std::nullopt, "failed");

    // A refusal from what a read of the request shows: the error the action answers, the `denied`
    // row and the refused count. Nothing has been changed. A request being sent is InFlight for a
    // cancel; for a resolve it is WrongState, as is any state but `needs_resolution`, and a
    // `needs_resolution` request with another attempt number than the caller saw is
    // AttemptMismatch.
    const auto deny = [&](RequestState state, std::int32_t attempt_no) -> Result<ResolutionResult> {
        ResolutionError error = ResolutionError::WrongState;
        if (plan.kind == Kind::Cancel) {
            if (state == RequestState::Sending)
                error = ResolutionError::InFlight;
        } else if (state == RequestState::NeedsResolution &&
                   attempt_no != plan.expected_attempt_no) {
            error = ResolutionError::AttemptMismatch;
        }
        (void)write("denied", " reason=" + std::string{resolution_error_name(error)} +
                                  " state=" + std::string{state_name(state)});
        return fail(error, state, "refused");
    };

    // The sender's owed outcome row goes before the change. After the change the reconciler would
    // build it from the new state and reason, and a send_again would move the attempt number on
    // before the row exists. The row is the one the reconciler builds, from the columns as they
    // are now; the flag of that attempt is cleared once it is stored. A reconciler that writes the
    // same row in between leaves two rows for one attempt (the reconciler's documented
    // at-least-once behaviour: the row is stored, then the flag is cleared), and the flag clear
    // then answers false, which is not an error. When the row cannot be built, the row or the
    // clear fails, nothing has changed and the call answers Unavailable (a read of the request
    // that fails answers as any read failure does). A request that is being sent is refused
    // (deny) without a row: the row builder makes none for it, and nothing is to be changed. The
    // caller returns the answer when there is one; no answer means the row is stored (or was not
    // owed) and the flag is clear. The request is read here, not taken from an earlier head read,
    // so the row reflects the columns now.
    const auto write_owed_row = [&]() -> std::optional<Result<ResolutionResult>> {
        const auto owed = backend_.record_of(plan.id);
        if (!owed) {
            (void)write("failure", " reason=owed_row_read");
            return read_failure(owed.error());
        }
        if (!owed->audit_owed)
            return std::nullopt;
        if (owed->state == RequestState::Sending)
            return deny(owed->state, owed->attempt_no);
        const auto row = build_outcome_row(*owed);
        bool stored = false;
        if (row && audit_) {
            try {
                stored = audit_(*row);
            } catch (...) {
                stored = false;
            }
        }
        if (!stored) {
            spdlog::warn("outbound_resolution: the owed outcome row of request {} was not "
                         "stored; nothing was changed",
                         plan.id);
            (void)write("failure", " reason=owed_row_unavailable");
            return fail(ResolutionError::Unavailable, std::nullopt, "failed");
        }
        const auto cleared = backend_.mark_audit_written(plan.id, owed->attempt_no);
        if (!cleared) {
            (void)write("failure", " reason=owed_flag_unavailable");
            return fail(ResolutionError::Unavailable, std::nullopt, "failed");
        }
        return std::nullopt;
    };
    // A request that was not owed a row at the first read is not touched here, and one that is
    // being sent is left to the change below, which does not match it.
    if (head->audit_owed && head->state != RequestState::Sending) {
        if (auto refused = write_owed_row())
            return *std::move(refused);
    }

    // The one guarded change.
    const auto run_change = [&]() -> ResolutionBackend::Result<TransitionOutcome> {
        switch (plan.kind) {
        case Kind::Cancel:
            return backend_.cancel(plan.id);
        case Kind::Delivered:
            return backend_.resolve_delivered(plan.id, plan.expected_attempt_no, plan.ref);
        case Kind::SendAgain:
            return backend_.resolve_send_again(plan.id, plan.expected_attempt_no, kDefaultTtl);
        case Kind::Abandon:
            return backend_.resolve_abandon(plan.id, plan.expected_attempt_no);
        }
        return std::unexpected(RequestError::DbError);
    };
    // Could the action's own guard match a request that reads as `now`, as far as the read shows?
    // The read does not show an ordering key, so a `dead` request counts for a cancel (the store
    // decides on the key).
    const auto guard_may_match = [&](const RequestHead& now) {
        if (plan.kind == Kind::Cancel)
            return now.state == RequestState::Pending || now.state == RequestState::RetryWait ||
                   now.state == RequestState::Dead;
        return now.state == RequestState::NeedsResolution &&
               now.attempt_no == plan.expected_attempt_no;
    };
    // What follows a change that matched nothing, for every kind of action: the ONE decision. `now`
    // is a fresh read that is not a repeat; `attempt` is 0 for the first change and 1 for the
    // second. A later condition for another retry goes here and nowhere else.
    enum class Step : std::uint8_t { Refuse, WriteOwedRowThenRetry, Retry };
    const auto next_step = [&](const RequestHead& now, int attempt) {
        // At most two changes are made.
        if (attempt != 0)
            return Step::Refuse;
        // A request being sent is not changed, and no row is built for it.
        if (now.state == RequestState::Sending)
            return Step::Refuse;
        // The sender settled or reclaimed the request after the first read: its own row is owed,
        // and the store's guards do not match a request that owes it.
        if (now.audit_owed)
            return Step::WriteOwedRowThenRetry;
        // The sender set the flag and cleared it again between the change and this read (its row
        // was stored): the request still reads as one the action takes.
        if (guard_may_match(now))
            return Step::Retry;
        return Step::Refuse;
    };
    // At most two changes (see next_step), the same for a cancel and for each resolve. A change
    // that matches nothing is followed by a fresh read of the request: a repeat is answered as
    // such; otherwise next_step decides whether the owed row is written and the change made once
    // more, the change made once more, or the action refused from that fresh read. The `attempted`
    // row is written once, before the first change.
    ResolutionBackend::Result<TransitionOutcome> change = std::unexpected(RequestError::DbError);
    for (int attempt = 0;; ++attempt) {
        change = run_change();
        if (!change) {
            (void)write("failure", " reason=" + std::string{request_error_name(change.error())});
            if (change.error() == RequestError::NotFound)
                return fail(ResolutionError::NotFound, std::nullopt, "refused");
            return fail(ResolutionError::Unavailable, std::nullopt, "failed");
        }
        if (change->applied)
            break;

        // A guard failed: read the request again to say which. It can have moved since the first
        // read (another operator, the sender), so the first read is not reused.
        const auto now = backend_.head_of(plan.id);
        if (!now) {
            (void)write("failure", " reason=" + std::string{request_error_name(now.error())});
            return read_failure(now.error());
        }
        if (is_repeat(*now)) {
            // Another call applied the same action between the read and the change.
            (void)write("success", " repeat=true state=" + std::string{state_name(now->state)});
            return repeat_result(*now);
        }
        const Step step = next_step(*now, attempt);
        if (step == Step::WriteOwedRowThenRetry) {
            if (auto refused = write_owed_row())
                return *std::move(refused);
            continue;
        }
        if (step == Step::Retry)
            continue;
        return deny(now->state, now->attempt_no);
    }

    // Applied. Losing the outcome row keeps the change and says so: the `attempted` row is the
    // durable record, and nothing here repeats the change.
    ResolutionResult result;
    result.request_id = plan.id;
    result.state = change->state_after;
    result.generation = change->generation;
    result.audit_persisted =
        write("success", " state=" + std::string{state_name(change->state_after)} +
                             " generation=" + std::to_string(change->generation));
    if (!result.audit_persisted) {
        spdlog::warn("outbound_resolution: the outcome audit row of request {} was not stored",
                     plan.id);
        if (metrics_ != nullptr)
            metrics_->counter(std::string{kResolutionAuditFailuresMetric},
                              {{"action", audit_action}})
                .increment();
    }
    count(label, "applied");
    return result;
}

} // namespace yuzu::server::outbound
