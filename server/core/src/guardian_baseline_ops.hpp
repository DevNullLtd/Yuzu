#pragma once

/// @file guardian_baseline_ops.hpp
/// The store sequences of the four Guardian Baseline write actions (create, update, deploy,
/// delete), shared by every surface that performs them. Core only: no httplib, no MCP.
///
/// What stays in each surface: its gates (authentication, permission, step-up, same-site), its
/// audit emission and its rendering. What lives here: the order of the reads and writes against
/// `BaselineStore` and `GuaranteedStateStore`, and the status each step maps to. The dashboard
/// fragment (`guardian_routes.cpp`) calls these today; the REST and MCP twins call the same
/// functions.
///
/// Hooks (all optional members of `BaselineOpsDeps`, built per request by the caller):
///   - `actor_fn` is called lazily, once, at the point just before the first write, after every
///     read and validation. An empty result is `ActorUnavailable` and nothing is written. The
///     dashboard's closure runs its authentication function there, so a session that has gone
///     away is noticed at the same moment as before. Delete never calls it. An empty `actor_fn`
///     on create, update or deploy is `ActorUnavailable` too.
///   - `attempt_fn` is called after `actor_fn` and before the first write. Returning false is
///     `AuditRefused` and nothing is written. The dashboard leaves it empty; a twin passes the
///     writer of its `attempted` audit row.
///   - `resolve_members` supplies the member set for a create or an update, in place of
///     `BaselineWriteInput::member_rule_ids`. It is called after the store and name checks. The
///     dashboard uses it because its form posts Guard names that it resolves to rule ids itself;
///     an `unexpected` text becomes `Invalid` with that text. When it is set, the input's own
///     member list is ignored and the existence check below is skipped (the resolver already read
///     the Guard list). When it is empty and the input has member ids, each id must name a Guard
///     in `guards` or the operation is `Invalid` with `unknown_rule_ids` set.

#include "guardian_baseline_ops_types.hpp"

#include <nlohmann/json_fwd.hpp>

#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {
class BaselineStore;
class GuaranteedStateStore;
} // namespace yuzu::server

namespace yuzu::server::guardian {

struct BaselineOpsDeps {
    /// Required. A null or closed store is `StoreUnavailable`.
    BaselineStore* baselines{nullptr};
    /// Used to check twin-supplied member ids and to bump the policy generation on a deploy or a
    /// delete of a deployed Baseline. Null skips the bump, as the dashboard does today.
    GuaranteedStateStore* guards{nullptr};
    /// The fleet push (scope, full_sync) -> agent count, or negative on failure. Empty means "not
    /// wired": a deploy or a delete of a deployed Baseline reports push_result -1.
    std::function<int(const std::string& scope, bool full_sync)> push_fn;
    std::function<std::optional<std::string>()> actor_fn;
    std::function<bool()> attempt_fn;
    std::function<std::expected<std::vector<std::string>, std::string>()> resolve_members;
    /// An update whose input replaces the member set must carry `expected_updated_at`; without it
    /// the update is `PreconditionRequired` and nothing is written. The REST and MCP twins set it
    /// (a caller that replaces the whole member list says which version of the Baseline it read).
    /// The dashboard leaves it false: its form carries the token itself when it has one. Ignored
    /// by a create.
    bool members_need_precondition{false};
};

/// Create a draft Baseline. The name is required; it is trimmed and checked by
/// `normalise_baseline_name`, and the trimmed name is what is stored and reported. The row and its
/// members are stored in ONE transaction (`BaselineStore::create_baseline_atomic`): a refused or
/// failed create stores nothing. A transaction that ends without reporting completion is
/// `OutcomeUnconfirmed`: the Baseline may exist.
BaselineOpResult create_baseline(const BaselineOpsDeps& deps, const BaselineWriteInput& input);

/// Update a Baseline's name, description and members. Writes only the columns of the update
/// (`BaselineStore::update_baseline_atomic`), so a deployed Baseline keeps its snapshot,
/// lifecycle and deploy stamps; changed members reach agents only after a deploy. An absent name
/// keeps the stored name, an absent description keeps the stored description and an absent member
/// list keeps the members: none of them is written. Input with no name, description or member
/// list (and no resolver) is `Invalid`. When `input.expected_updated_at` is set the update is
/// applied only if the Baseline still carries that `updated_at`: a stale token is
/// `PreconditionFailed` and nothing is written. The write is ONE transaction (fields, compare and
/// member replace together), so the compare also catches a change that lands after the read and
/// covers the member replace; a failure whose cause is known rolls the whole update back. A
/// transaction that ends without reporting completion is `OutcomeUnconfirmed`: the Baseline may
/// carry the change. A name in the input is trimmed and checked by `normalise_baseline_name` like a
/// create's. With `deps.members_need_precondition` an input that replaces the members without
/// `expected_updated_at` is `PreconditionRequired`.
BaselineOpResult update_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id,
                                 const BaselineWriteInput& input);

/// Deploy a Baseline fleet-wide: snapshot the live members as the enforced set, mark it
/// deployed, bump the policy generation and run a full-sync push. The push result is in
/// `push_result`; a deploy whose push did not run or failed is still `Ok`.
BaselineOpResult deploy_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id);

/// Delete a Baseline. When it was deployed, also bump the policy generation and run a full-sync
/// push (`was_deployed`, `push_result`).
BaselineOpResult delete_baseline(const BaselineOpsDeps& deps, const std::string& baseline_id);

/// Read one Baseline back as a `BaselineView` (the row, then its members with the degrade-
/// distinguishable member read). The inner optional is empty when no such Baseline exists; the
/// unexpected text is the store's (or "Baseline store unavailable.") when a read degraded.
std::expected<std::optional<BaselineView>, std::string>
read_baseline_view(const BaselineOpsDeps& deps, const std::string& baseline_id);

/// Make a twin's answer carry the token the write itself produced (`result.updated_at`) instead of
/// the one a read-back found. The members and flags still come from the read-back, but the token
/// is the only part a caller acts on: if a second write landed in between, the older token makes
/// the caller's next conditional update refuse as stale, not overwrite changes it never saw. A
/// result with no token (deploy, delete) leaves the view alone.
void stamp_write_token(BaselineView& view, const BaselineOpResult& result);

/// The view's JSON object, keys in this order: baseline_id, name, description, lifecycle,
/// updated_at, member_rule_ids, members_changed_since_deploy, redeploy_required. The ONE
/// projection the REST and MCP twins share.
nlohmann::ordered_json baseline_view_json(const BaselineView& view);

/// The name rules every surface shares, applied by create_baseline and update_baseline (so the
/// dashboard form is covered) and by `parse_baseline_write`: leading and trailing ASCII spaces
/// (0x20 only) are removed, then the name must be 1 to kBaselineNameMaxBytes bytes of valid UTF-8
/// with no byte below 0x20 or 0x7f, and not blank. Returns the trimmed name, which is the name that
/// is stored, compared for uniqueness and reported. Text on refusal: "name must be 1 to 200 bytes"
/// (empty, or over the bound after trimming), "name must not be blank" (only spaces), "name must
/// not contain control characters", "name must be valid UTF-8". Other Unicode (invisible or
/// direction-changing characters, other spaces) is accepted as sent. Idempotent.
[[nodiscard]] std::expected<std::string, std::string> normalise_baseline_name(std::string_view raw);

/// Pure parse and bounds check of a twin request body. Strict: an unknown field is refused.
/// Fields: `name` (string, checked and trimmed by `normalise_baseline_name`), `description`
/// (string, at most kBaselineDescriptionMaxBytes bytes), `member_rule_ids` (array of at most
/// kBaselineMemberIdsMax strings, each a valid rule id (`is_valid_rule_id`:
/// [A-Za-z0-9._-]{1,kBaselineMemberIdMaxBytes}). Create
/// requires `name`; update requires at least one of the three. The error is a plain sentence a
/// surface can put in a 400 / invalid-params message. Does not touch any store.
std::expected<BaselineWriteInput, std::string> parse_baseline_write(const nlohmann::json& body,
                                                                    BaselineWriteMode mode);

/// Parse the precondition an update carries: the `updated_at` a read of the Baseline returned,
/// as decimal digits, optionally inside ONE pair of double quotes (REST `If-Match`; MCP
/// `if_match`). `field` names the caller's own spelling in the refusal text. Refuses an empty
/// value, `*`, a weak validator (`W/`), a list, a sign, non-digits and a value over 18 digits;
/// the text never echoes the value. The REST route hands a repeated header over joined with ","
/// so a repeat is refused exactly as a list is.
[[nodiscard]] std::expected<std::int64_t, std::string>
parse_baseline_if_match(std::string_view raw, std::string_view field = "If-Match");

/// True for an id the store mints: exactly 12 lower-case hexadecimal characters. A twin checks it
/// before any audit row or store read, so a malformed id never reaches either.
bool baseline_id_is_wellformed(std::string_view id) noexcept;

/// Which twin is answering, so the text a failure carries names that surface's own route or tool.
enum class BaselineSurface { Rest, Mcp };

/// How a twin refuses a create or an update that did not succeed. InvalidInput, NotFound,
/// Conflict, PreconditionFailed and PreconditionRequired refuse the request (REST 400, 404, 409,
/// 412, 428; MCP -32602). StoreFault (REST 503), ActorUnavailable (the dashboard's session gone:
/// the twins always have an actor) and OutcomeUnconfirmed (REST 503) are faults (MCP -32603). Only
/// a failure with `retryable` set carries retry advice (`retry_after_ms`): a StoreFault, where
/// repeating the request as sent can succeed. OutcomeUnconfirmed carries none: the caller reads the
/// Baseline first.
enum class BaselineFailureKind {
    InvalidInput,
    NotFound,
    Conflict,
    PreconditionFailed,
    StoreFault,
    ActorUnavailable,
    OutcomeUnconfirmed,
    PreconditionRequired,
};

/// A stable lower-case token for a kind, for logs and tests; "unknown" for a value past the last.
constexpr std::string_view baseline_failure_kind_name(BaselineFailureKind k) noexcept {
    switch (k) {
    case BaselineFailureKind::InvalidInput:
        return "invalid_input";
    case BaselineFailureKind::NotFound:
        return "not_found";
    case BaselineFailureKind::Conflict:
        return "conflict";
    case BaselineFailureKind::PreconditionFailed:
        return "precondition_failed";
    case BaselineFailureKind::StoreFault:
        return "store_fault";
    case BaselineFailureKind::ActorUnavailable:
        return "actor_unavailable";
    case BaselineFailureKind::OutcomeUnconfirmed:
        return "outcome_unconfirmed";
    case BaselineFailureKind::PreconditionRequired:
        return "precondition_required";
    }
    return "unknown";
}

/// The one description of a failed create or update that both twins render: the text the caller
/// sees and the closing audit row, so the two surfaces cannot word or record the same failure
/// differently.
struct BaselineFailure {
    BaselineFailureKind kind{BaselineFailureKind::StoreFault};
    std::string message;
    std::string remediation; ///< empty when there is none
    /// "denied" for an input or lookup refusal, "failure" for a conflict or a store fault.
    std::string audit_result;
    std::string audit_target;
    std::string audit_detail;
    /// True when repeating the request as sent can succeed (a store fault): the answer then
    /// carries `retry_after_ms`.
    bool retryable{false};
};

/// What the `attempted` audit row says was asked for: the fields present and their sizes, with
/// the name passed through `audit_token`.
std::string baseline_request_summary(const BaselineWriteInput& input);

/// The detail of a `success` closing row, in this order: `name=<token>`, `members=<N>` (the
/// distinct ids stored; `unchanged` for an update that sent no member list), `members_sha256=<hex>`
/// (only when members were written), and for an update `prev_name=<token>` and
/// `deployed=true|false`.
std::string baseline_success_detail(BaselineWriteMode mode, const BaselineOpResult& result);

/// Describe a create or update result that is neither `Ok` nor `AuditRefused` (the attempt hook
/// already answered that one); nullopt for those two. `request_target` is the id the request
/// named (empty for a create, which has none until the store mints it).
std::optional<BaselineFailure> baseline_failure(BaselineSurface surface, BaselineWriteMode mode,
                                                const std::string& request_target,
                                                const BaselineOpResult& result);

} // namespace yuzu::server::guardian
