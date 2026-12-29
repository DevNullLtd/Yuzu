#include "outbound_resolution_service.hpp"

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule
#include <yuzu/metrics.hpp>

#include <spdlog/spdlog.h>

#include <array>
#include <expected>
#include <optional>
#include <utility>
#include <vector>

#include "outbound_audit_reconciler.hpp" // build_outcome_row: the one owed-row builder
#include "outbound_connection_store.hpp"
#include "outbound_pack.hpp"
#include "outbound_request_store.hpp"
#include "outbound_url_policy.hpp" // url_has_control_bytes: the one C0/DEL rule
#include "web_utils.hpp"           // audit_token

namespace yuzu::server::outbound {

namespace {

constexpr std::array<std::string_view, 6> kActionLabels = {"cancel",  "delivered", "send_again",
                                                           "abandon", "replay",    "preview"};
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

/// Equal tokens, compared without stopping at the first difference.
bool tokens_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size())
        return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return diff == 0;
}

/// Does the request's latest claim leave an effect the engine cannot rule out? Only the attempt of
/// the latest claim is looked at: the attempt row with the highest attempt number counts when its
/// number is `current_attempt_no`. A claim refused before the send writes no attempt row, and the
/// highest row is then an earlier claim's, which is not looked at: an earlier attempt that may have
/// had an effect ended in `needs_resolution`, and the request left it only by an operator's send
/// again, who accepted the duplicate risk then. So a replay of a request that an operator sent
/// again, whose latest claim was then refused before the send, is not refused here: the operator
/// who replays it reads the request's audit rows (the outcome rows of its attempts and the resolve
/// rows) and searches the vendor first. For the latest claim's row the
/// answer is true when it has no settled result, arrived late, or ended ambiguous or by an
/// exception. No such row (a request refused before any send) is false.
bool effect_unknown(const std::vector<AttemptEvidence>& attempts, std::int32_t current_attempt_no) {
    const AttemptEvidence* latest = nullptr;
    for (const auto& attempt : attempts) {
        if (latest == nullptr || attempt.attempt_no >= latest->attempt_no)
            latest = &attempt;
    }
    if (latest == nullptr || latest->attempt_no != current_attempt_no)
        return false;
    return !latest->result || !latest->settled_at_ms || latest->late_result ||
           *latest->result == attempt_result::kAmbiguous ||
           *latest->result == attempt_result::kException;
}

/// Why a request in `needs_resolution` cannot be sent again because of its check: the check found
/// more than one row (DuplicateFound, for good) or is still open (CheckOpen). Any other request,
/// and a request in another state, has no such refusal. Only `send_again` and the preview use this;
/// dead_duplicate_refusal is the twin for a `dead` request.
std::optional<ResolutionError> open_check_refusal(RequestState state, bool duplicate_found,
                                                  bool check_open) noexcept {
    if (state != RequestState::NeedsResolution)
        return std::nullopt;
    if (duplicate_found)
        return ResolutionError::DuplicateFound;
    if (check_open)
        return ResolutionError::CheckOpen;
    return std::nullopt;
}

std::optional<ResolutionError> open_check_refusal(const RequestHead& head) noexcept {
    return open_check_refusal(head.state, head.duplicate_found, head.check_open);
}

/// Why a `dead` request cannot be replayed: a check found more than one row (DuplicateFound, for
/// good). A late answer can set that on a request an operator already sent again, which then ends
/// `dead`; a replay is a send again, so it is refused as a send_again is. Any other request, and a
/// request in another state, has no such refusal. Only the replay and the preview use this.
std::optional<ResolutionError> dead_duplicate_refusal(RequestState state,
                                                      bool duplicate_found) noexcept {
    if (state == RequestState::Dead && duplicate_found)
        return ResolutionError::DuplicateFound;
    return std::nullopt;
}

std::optional<ResolutionError> dead_duplicate_refusal(const RequestHead& head) noexcept {
    return dead_duplicate_refusal(head.state, head.duplicate_found);
}

/// A read failure of the store as the service reports it.
ResolutionFailure read_fault(RequestError error,
                             std::optional<RequestState> current = std::nullopt) {
    if (error == RequestError::NotFound)
        return {ResolutionError::NotFound, current, std::nullopt};
    return {ResolutionError::Unavailable, current, std::nullopt};
}

/// What a preview of one request yields: the preview and the token it must carry.
struct Built {
    ReplayPreview preview;
    std::string token;
};

/// The preview of request `id` as it is now. `required` is the one state the request must be in
/// (nullopt: `dead` or `needs_resolution`); `expected_attempt`, when set, must be its attempt
/// number; `payload_dropped` is what the store said about the payload; `scope` is whose requests
/// the read admits. Failures, in order: NotFound (also a request `scope` does not admit) or
/// Unavailable, WrongState, AttemptMismatch, then PayloadExpired or NotReplayable when the
/// preview refuses, and Unavailable when the token cannot be made (an empty token never matches).
std::expected<Built, ResolutionFailure> build(const ResolutionBackend& backend, std::string_view id,
                                              std::optional<RequestState> required,
                                              std::optional<std::int32_t> expected_attempt,
                                              bool payload_dropped, const RequestReadScope& scope) {
    const auto record = backend.record_with_variables_of(id, scope);
    if (!record)
        return std::unexpected(read_fault(record.error()));
    const bool state_ok = required ? record->state == *required
                                   : (record->state == RequestState::Dead ||
                                      record->state == RequestState::NeedsResolution);
    if (!state_ok)
        return std::unexpected(
            ResolutionFailure{ResolutionError::WrongState, record->state, std::nullopt});
    if (expected_attempt && record->attempt_no != *expected_attempt)
        return std::unexpected(
            ResolutionFailure{ResolutionError::AttemptMismatch, record->state, std::nullopt});

    const auto connection = backend.connection_of(record->connection_id);
    const Connection* connection_ptr = nullptr;
    if (connection)
        connection_ptr = &*connection;
    else if (connection.error() != ConnectionError::NotFound)
        return std::unexpected(
            ResolutionFailure{ResolutionError::Unavailable, std::nullopt, std::nullopt});

    auto preview =
        build_preview(PreviewInput{*record, connection_ptr, backend.catalogue(), payload_dropped});
    if (!preview) {
        if (preview.error() == PreviewRefusal::PayloadExpired)
            return std::unexpected(
                ResolutionFailure{ResolutionError::PayloadExpired, record->state, std::nullopt});
        return std::unexpected(
            ResolutionFailure{ResolutionError::NotReplayable, record->state, preview.error()});
    }
    if (connection_ptr == nullptr) // a preview of a removed connection is a refusal; fail closed
        return std::unexpected(
            ResolutionFailure{ResolutionError::Unavailable, std::nullopt, std::nullopt});
    auto token = preview_token(*record, *connection_ptr, record->generation + 1);
    if (token.empty()) // the digest provider failed: unknown is not a match
        return std::unexpected(
            ResolutionFailure{ResolutionError::Unavailable, std::nullopt, std::nullopt});
    return Built{std::move(*preview), std::move(token)};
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
// Cancel, resolve and replay are gated by OutboundRequest:Write alone, so their reads (head_of,
// record_of, attempts_for) pass every submitter's scope, by name; so does the read of
// record_with_variables_of that a replay, and a send_again with a preview token, make. The
// preview's reads (head_of, record_with_variables_of) pass its caller's scope.
ResolutionBackend::Result<RequestHead>
StoreResolutionBackend::head_of(std::string_view id, const RequestReadScope& scope) const {
    return requests_.head_of(id, scope);
}
ResolutionBackend::Result<RequestRecord> StoreResolutionBackend::record_of(std::string_view id) const {
    return requests_.get(id, RequestReadScope::all(), false);
}
ResolutionBackend::Result<bool>
StoreResolutionBackend::mark_audit_written(std::string_view id, std::int32_t attempt_no,
                                           std::string_view outcome_reason) {
    return requests_.mark_audit_written(id, attempt_no, outcome_reason);
}
ResolutionBackend::Result<TransitionOutcome>
StoreResolutionBackend::cancel(std::string_view id, RequestState from, std::int32_t attempt_no) {
    return requests_.cancel(id, from, attempt_no);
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

ResolutionBackend::Result<RequestRecord>
StoreResolutionBackend::record_with_variables_of(std::string_view id,
                                                 const RequestReadScope& scope) const {
    return requests_.get(id, scope, true);
}
ResolutionBackend::Result<TransitionOutcome>
StoreResolutionBackend::replay_dead(std::string_view id, std::int32_t attempt_no,
                                    std::chrono::seconds ttl) {
    return requests_.replay_dead(id, attempt_no, ttl);
}
ResolutionBackend::Result<bool> StoreResolutionBackend::payload_dropped(std::string_view id) const {
    return requests_.payload_dropped(id);
}
ResolutionBackend::Result<std::vector<AttemptEvidence>>
StoreResolutionBackend::attempts_for(std::string_view id) const {
    // The replay's own check, behind the Write gate: every submitter's attempts, by name.
    return requests_.attempts_for(id, RequestReadScope::all());
}
ResolutionBackend::ConnectionResult StoreResolutionBackend::connection_of(std::int64_t id) const {
    if (connections_ == nullptr)
        return std::unexpected(ConnectionError::StoreUnavailable);
    return connections_->get(id);
}
const DefinitionCatalogue& StoreResolutionBackend::catalogue() const {
    static const DefinitionCatalogue kNone{std::vector<Pack>{}};
    return catalogue_ != nullptr ? *catalogue_ : kNone;
}

// --- the service ---------------------------------------------------------------------------------

/// What one validated action asks for.
struct ResolutionService::Plan {
    enum class Kind : std::uint8_t { Cancel, Delivered, SendAgain, Abandon, Replay };
    Kind kind = Kind::Cancel;
    std::string id;
    std::int32_t expected_attempt_no = 0; ///< unused for a cancel
    std::string ref;                      ///< delivered only; empty when none
    std::string note;                     ///< empty when none
    std::string token; ///< replay, send_again: the preview token; empty when none

    [[nodiscard]] std::string_view action_label() const noexcept {
        return kActionLabels[static_cast<std::size_t>(kind)];
    }
    [[nodiscard]] std::string_view audit_action() const noexcept {
        if (kind == Kind::Cancel)
            return kCancelAuditAction;
        return kind == Kind::Replay ? kReplayAuditAction : kResolveAuditAction;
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
                       "repeat: nothing changed, refused: the request was not in a state or "
                       "shape the action works on, failed: the store or audit record was "
                       "unavailable)",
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
    for (const auto action : {kCancelAuditAction, kResolveAuditAction, kReplayAuditAction})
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
    const bool ref_bad = command.external_ref && (plan.kind != Plan::Kind::Delivered ||
                                                  !valid_external_ref(*command.external_ref));
    // A preview token belongs to `send_again` only, and must have the token's shape.
    const bool token_bad = command.preview_token && (plan.kind != Plan::Kind::SendAgain ||
                                                     !valid_preview_token(*command.preview_token));
    if (actor.principal.empty() || !looks_like_uuid(command.id) ||
        command.expected_attempt_no < 0 || ref_bad || token_bad ||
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
    if (command.preview_token)
        plan.token = *command.preview_token;
    if (command.note)
        plan.note = *command.note;
    return run(actor, plan);
}

ResolutionService::Result<ResolutionResult>
ResolutionService::replay(const Actor& actor, const ReplayCommand& command) {
    if (actor.principal.empty() || !looks_like_uuid(command.id) ||
        command.expected_attempt_no < 0 || !valid_preview_token(command.preview_token) ||
        (command.note && !valid_note(*command.note))) {
        count("replay", "refused");
        return std::unexpected(ResolutionFailure{ResolutionError::BadRequest, std::nullopt});
    }
    Plan plan;
    plan.kind = Plan::Kind::Replay;
    plan.id = command.id;
    plan.expected_attempt_no = command.expected_attempt_no;
    plan.token = command.preview_token;
    if (command.note)
        plan.note = *command.note;
    return run(actor, plan);
}

ResolutionService::Result<ReplayPreview> ResolutionService::preview(const Actor& actor,
                                                                    std::string_view id,
                                                                    const RequestReadScope& scope) {
    const auto refuse = [&](ResolutionFailure failure) -> Result<ReplayPreview> {
        count("preview", failure.error == ResolutionError::Unavailable ? "failed" : "refused");
        return std::unexpected(failure);
    };
    if (actor.principal.empty() || !looks_like_uuid(id))
        return refuse({ResolutionError::BadRequest, std::nullopt, std::nullopt});
    if (!backend_.open())
        return refuse({ResolutionError::Unavailable, std::nullopt, std::nullopt});
    // The head is read with the caller's scope: a request it does not admit is NotFound here, as
    // an unknown id is, before any state of that request is told. A request whose check is open,
    // or found more than one row, is not previewed: it cannot be sent again or replayed, so no
    // token is made for it.
    const auto head = backend_.head_of(id, scope);
    if (!head)
        return refuse(read_fault(head.error()));
    if (const auto open_check = open_check_refusal(*head))
        return refuse({*open_check, head->state, std::nullopt});
    if (const auto duplicate = dead_duplicate_refusal(*head))
        return refuse({*duplicate, head->state, std::nullopt});
    // The store's word on the payload, so a dropped payload is told from a record that has none.
    // It reads one column and takes no scope, so it is reached only for a request the scoped head
    // above admitted.
    const auto dropped = backend_.payload_dropped(id);
    if (!dropped)
        return refuse(read_fault(dropped.error()));
    auto built = build(backend_, id, std::nullopt, std::nullopt, *dropped, scope);
    if (!built)
        return refuse(built.error());
    count("preview", "applied");
    return std::move(built->preview);
}

std::optional<ResolutionFailure> ResolutionService::precheck(const Plan& plan,
                                                             const RequestHead& head) const {
    const bool replay = plan.kind == Plan::Kind::Replay;
    // The request must be in the state the action works on, at the attempt the caller saw, before
    // its token is looked at: a refusal here changes nothing, so a token that was never checked
    // cannot be followed by a change.
    const RequestState required = replay ? RequestState::Dead : RequestState::NeedsResolution;
    if (head.state != required)
        return ResolutionFailure{ResolutionError::WrongState, head.state, std::nullopt};
    if (head.attempt_no != plan.expected_attempt_no)
        return ResolutionFailure{ResolutionError::AttemptMismatch, head.state, std::nullopt};
    const auto dropped = backend_.payload_dropped(plan.id);
    if (!dropped)
        return read_fault(dropped.error());
    if (replay) {
        if (*dropped)
            return ResolutionFailure{ResolutionError::PayloadExpired, head.state, std::nullopt};
        const auto attempts = backend_.attempts_for(plan.id);
        if (!attempts)
            return read_fault(attempts.error());
        if (effect_unknown(*attempts, head.attempt_no))
            return ResolutionFailure{ResolutionError::EffectUnknown, head.state, std::nullopt};
    }
    // A replay and a `send_again` are gated by OutboundRequest:Write alone: every submitter's.
    const auto built = build(backend_, plan.id, required, plan.expected_attempt_no, *dropped,
                             RequestReadScope::all());
    if (!built)
        return built.error();
    if (!tokens_equal(built->token, plan.token))
        return ResolutionFailure{ResolutionError::PreviewStale, head.state, std::nullopt};
    return std::nullopt;
}

ResolutionService::Result<ResolutionResult> ResolutionService::run(const Actor& actor,
                                                                   const Plan& plan) {
    using Kind = Plan::Kind;
    const auto label = plan.action_label();
    const auto fail = [&](ResolutionError error, std::optional<RequestState> current,
                          const char* result) -> Result<ResolutionResult> {
        count(label, result);
        return std::unexpected(ResolutionFailure{error, current, std::nullopt});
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
        case Kind::Replay:
            return head.state == RequestState::Pending && reason_is(reason::kOperatorReplayed) &&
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

    const auto head = backend_.head_of(plan.id, RequestReadScope::all());
    if (!head)
        return read_failure(head.error());
    if (is_repeat(*head))
        return repeat_result(*head);

    // A send_again of a request whose check is open, or found more than one row, and a replay of a
    // `dead` request on which a check found more than one row, are refused before anything is
    // written. The store's guard is the authority: a request that reaches it in this state anyway
    // matches nothing, and the fresh read below answers the same.
    if (plan.kind == Kind::SendAgain) {
        if (const auto open_check = open_check_refusal(*head))
            return fail(*open_check, head->state, "refused");
    }
    if (plan.kind == Kind::Replay) {
        if (const auto duplicate = dead_duplicate_refusal(*head))
            return fail(*duplicate, head->state, "refused");
    }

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
    // Empty until a second change is made from a fresh read that shows another state or attempt
    // than the first read: then every later row of this action names the state and attempt that
    // change was made from (`from` stays what the first read saw).
    std::string changed_from;
    const auto write = [&](const char* result, const std::string& more) {
        if (!audit_)
            return false;
        try {
            return audit_({principal, correlation, audit_action, result, plan.id,
                           base + changed_from + more, actor.attribution});
        } catch (...) {
            spdlog::warn("outbound_resolution: the audit sink threw");
            return false;
        }
    };
    if (!write("attempted", std::string{}))
        return fail(ResolutionError::Unavailable, std::nullopt, "failed");

    // A replay, and a send_again that carries a preview token, are checked against the request as
    // it is now after the `attempted` row: a refusal writes its `denied` row (a read that failed,
    // its `failure` row), changes nothing and writes no owed row.
    if (plan.kind == Kind::Replay || (plan.kind == Kind::SendAgain && !plan.token.empty())) {
        if (const auto refused = precheck(plan, *head)) {
            const bool fault = refused->error == ResolutionError::Unavailable ||
                               refused->error == ResolutionError::NotFound;
            std::string more = " reason=" + std::string{resolution_error_name(refused->error)};
            if (refused->current_state)
                more += " state=" + std::string{state_name(*refused->current_state)};
            if (refused->refusal)
                more += " refusal=" + std::string{preview_refusal_name(*refused->refusal)};
            (void)write(fault ? "failure" : "denied", more);
            count(label, refused->error == ResolutionError::Unavailable ? "failed" : "refused");
            return std::unexpected(*refused); // keeps `refusal`, which `fail` does not carry
        }
    }

    // A refusal from what a read of the request shows: the error the action answers, the `denied`
    // row and the refused count. Nothing has been changed. A request being sent is InFlight for a
    // cancel and WrongState for the other four. A replay works on a `dead` request: at another
    // attempt number than the caller saw it is AttemptMismatch; at the expected attempt it is
    // PayloadExpired when the store says the payload was dropped, else WrongState (the reads do
    // not show the dropped payload, so it is asked here). A resolve works on `needs_resolution`:
    // at another attempt number it is AttemptMismatch. Any other state is WrongState.
    // A send_again of a request whose check is open (or found more than one row) is CheckOpen
    // (DuplicateFound) whatever its attempt number, and a replay of a `dead` request on which a
    // check found more than one row is DuplicateFound likewise; `open_check` carries that from the
    // read.
    const auto deny = [&](RequestState state, std::int32_t attempt_no,
                          std::optional<ResolutionError> open_check =
                              std::nullopt) -> Result<ResolutionResult> {
        ResolutionError error = ResolutionError::WrongState;
        if (open_check) {
            error = *open_check;
        } else if (plan.kind == Kind::Cancel) {
            if (state == RequestState::Sending)
                error = ResolutionError::InFlight;
        } else if (state == (plan.kind == Kind::Replay ? RequestState::Dead
                                                       : RequestState::NeedsResolution)) {
            if (attempt_no != plan.expected_attempt_no) {
                error = ResolutionError::AttemptMismatch;
            } else if (plan.kind == Kind::Replay) {
                const auto dropped = backend_.payload_dropped(plan.id);
                if (dropped && *dropped)
                    error = ResolutionError::PayloadExpired;
            }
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
        // The flag clears only while the request still holds the reason the row was built from.
        // A false answer has two causes. The request holds another reason: the flag stays set,
        // and the change below then matches nothing (the store's guards refuse a request that
        // owes its row), so the second pass of the loop reads the request again, writes the row
        // for the reason it holds, and a request that still owes is refused, never resolved. Or
        // the flag was already clear (the reconciler stored the row and cleared it first): the
        // change below then goes on.
        const auto cleared = backend_.mark_audit_written(plan.id, owed->attempt_no,
                                                         owed->outcome_reason.value_or(""));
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

    // The one guarded change. Only a cancel uses the state and attempt of the read it is made
    // from; the other four use the attempt number the caller named.
    const auto run_change =
        [&](const RequestHead& at) -> ResolutionBackend::Result<TransitionOutcome> {
        switch (plan.kind) {
        case Kind::Cancel:
            return backend_.cancel(plan.id, at.state, at.attempt_no);
        case Kind::Delivered:
            return backend_.resolve_delivered(plan.id, plan.expected_attempt_no, plan.ref);
        case Kind::SendAgain:
            return backend_.resolve_send_again(plan.id, plan.expected_attempt_no, kDefaultTtl);
        case Kind::Abandon:
            return backend_.resolve_abandon(plan.id, plan.expected_attempt_no);
        case Kind::Replay:
            return backend_.replay_dead(plan.id, plan.expected_attempt_no, kDefaultTtl);
        }
        return std::unexpected(RequestError::DbError);
    };
    // Could the action's own guard match a request that reads as `now`, as far as the read shows?
    // The read does not show an ordering key, so a `dead` request counts for a cancel (the store
    // decides on the key). It does not show a dropped payload either, so a `dead` request at the
    // expected attempt counts for a replay (the store decides on the payload).
    const auto guard_may_match = [&](const RequestHead& now) {
        switch (plan.kind) {
        case Kind::Cancel:
            return now.state == RequestState::Pending || now.state == RequestState::RetryWait ||
                   now.state == RequestState::Dead;
        case Kind::Replay:
            return now.state == RequestState::Dead && now.attempt_no == plan.expected_attempt_no;
        case Kind::Delivered:
        case Kind::SendAgain:
        case Kind::Abandon:
            return now.state == RequestState::NeedsResolution &&
                   now.attempt_no == plan.expected_attempt_no;
        }
        return false;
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
        // A request whose check opened or whose check found more than one row since the first read
        // is refused; a second change would match nothing.
        if (plan.kind == Kind::SendAgain && open_check_refusal(now))
            return Step::Refuse;
        // A request on which a check found more than one row since the first read is not replayed.
        if (plan.kind == Kind::Replay && dead_duplicate_refusal(now))
            return Step::Refuse;
        // Only an operator's replay or send again raises the generation, so a request at another
        // generation is no longer the one this operator read: a second cancel would end what
        // another operator just replayed, and a preview token checked against the first read names
        // the generation that read showed.
        if (now.generation != head->generation)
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
    // At most two changes (see next_step), the same for each of the five actions. A change that
    // matches nothing is followed by a fresh read of the request: a repeat is answered as such;
    // otherwise next_step decides whether the owed row is written and the change made once more,
    // the change made once more, or the action refused from that fresh read. The first change is
    // made from the first read and the second from the fresh read. The `attempted` row is written
    // once, before the first change.
    RequestHead made_from = *head;
    ResolutionBackend::Result<TransitionOutcome> change = std::unexpected(RequestError::DbError);
    for (int attempt = 0;; ++attempt) {
        change = run_change(made_from);
        if (!change) {
            (void)write("failure", " reason=" + std::string{request_error_name(change.error())});
            if (change.error() == RequestError::NotFound)
                return fail(ResolutionError::NotFound, std::nullopt, "refused");
            if (change.error() == RequestError::QueueFull)
                return fail(ResolutionError::QueueFull, std::nullopt, "refused");
            // The statement matched and the commit then failed: whether the change was made is not
            // known. It is not made again and the request is not read again here; the caller reads
            // it. Unavailable would say that nothing was changed.
            if (change.error() == RequestError::OutcomeUnknown)
                return fail(ResolutionError::OutcomeUnknown, std::nullopt, "failed");
            return fail(ResolutionError::Unavailable, std::nullopt, "failed");
        }
        if (change->applied)
            break;

        // A guard failed: read the request again to say which. It can have moved since the first
        // read (another operator, the sender), so the first read is not reused.
        const auto now = backend_.head_of(plan.id, RequestReadScope::all());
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
        }
        if (step == Step::Refuse)
            return deny(
                now->state, now->attempt_no,
                plan.kind == Kind::SendAgain
                    ? open_check_refusal(*now)
                    : (plan.kind == Kind::Replay ? dead_duplicate_refusal(*now) : std::nullopt));
        // The second change is made from this read. When this read shows another state or attempt
        // than the first, every later row names them.
        if (now->state != head->state || now->attempt_no != head->attempt_no)
            changed_from = " changed_from=" + std::string{state_name(now->state)} +
                           " changed_attempt_no=" + std::to_string(now->attempt_no);
        made_from = *now;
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
