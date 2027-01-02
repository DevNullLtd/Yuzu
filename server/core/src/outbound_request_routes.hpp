#pragma once

/// @file outbound_request_routes.hpp
/// `/api/v1/outbound/requests` (PR 1.8): submit (POST), list (GET) and read one (GET by id) of
/// outbound requests, and the batch submit `POST /api/v1/outbound/requests/batch`. The MCP twins
/// are mcp_tools_outbound.cpp; the request views and the refusal table are shared with them
/// (request_item_view, request_view, outbound_submit_common.hpp).
///
/// GATE, in order, on a submit and on a batch (one shared function, each with its own audit verb
/// and step-up label): `auth_fn`; an engine principal is refused; `perm_fn` for
/// `OutboundRequest:Execute` (it also refuses a service-scoped token and, for an MCP-tier token,
/// answers the tier policy's 403: the supervised tier must use the MCP tool and its approval
/// ticket, every other MCP tier is refused); a federated principal (an id containing a colon,
/// including a token owned by one) is refused; the same-site check of a cookie session; MFA
/// step-up (`step_up_fn`; the kRequired row is in step_up_policy.hpp); then the service (503 when
/// it or the store is not open; for a batch, that is also the answer of a call with no runner,
/// `batch_fn`). A read is, in order: `auth_fn`; `perm_fn` for
/// `OutboundRequest:Read`; the service and store are open (503 when not); then `read_scope_fn`,
/// which gives the caller's scope (outbound_request_visibility.hpp): every submitter's requests
/// for a caller who holds `OutboundRequestAll:Read`, else the caller's own. The username it is
/// given is the session's from `auth_fn`. An unwired `auth_fn` or `perm_fn` answers 503, and so
/// does a missing `read_scope_fn` or a scope that could not be decided, with the answer of a
/// store that is unavailable and with no read of the store.
///
/// ANSWERS of a submit: 202 new, 200 the same caller key and payload again (`existing`), 400 a
/// caller fault (the body, a definition, a variable, the key, the lifetime, an unknown connection),
/// 403, 404 (a read of an unknown id), 409 (the key used for another payload, a paused connection,
/// a definition the connection does not allow), 413 (a body over the cap), 429 (the queue is full),
/// 503 (the store, the audit store or the queue lock is unavailable). A refusal that waiting can
/// cure carries `Retry-After` and `retry_after_ms` (outbound_submit_common.hpp: 30 seconds for a
/// full queue, 5 for a store fault). A lost commit answers 503 with no hint: the caller reads the
/// request by its key or submits again with the same key.
///
/// THE BATCH (outbound_submit_batch.hpp). After the gate: a body over kBatchBodyMaxBytes is 413; a
/// body that is not one JSON object with unique keys, and any fault `parse_batch` finds in the call
/// (kRestBatchLimits: 1 to 100 items, `ttl_seconds` up to 7 days, no `approval_id`, a caller key on
/// every item, no repeated connection, definition and caller key), is 400 with the reason of the
/// fault and fixed text, and nothing is queued. Then `batch_fn` runs the items in order. An error
/// that stopped the first item, or the first audit row not stored (`call_error`), answers exactly
/// as the single submit answers that error. Every other outcome is 200 with `batch_view`: a batch
/// whose items were all refused, or were queued in part, is 200 too. A row of the call, or an
/// item's success row, that was not stored keeps the status and sets `Sec-Audit-Failed`, on an
/// error answer too; a 200 also puts `audit_persisted: false` in the answer. The body-cap row of
/// the path has its own class (body_cap_policy.hpp).
///
/// AUDIT: the submit itself is audited by the enqueue service (`outbound.request.submit`:
/// attempted, then success or failure; a lost success row keeps the 2xx, sets `Sec-Audit-Failed`
/// and `audit_persisted: false`). This route writes one row of its own only for what it refuses
/// itself before the service runs: a federated principal, an engine principal and a body that does
/// not parse (result `denied`); the permission and tier gates write their own. A batch writes
/// those rows under `outbound.request.submit_batch`; the runner writes the rows of the call and
/// the enqueue service the rows of its items. A read writes no
/// `outbound.request.*` row. The scope check of a list or get (`resolve_request_read_scope`)
/// writes no row for the permission decision, for every credential class: the scope is a
/// projection choice, not an access attempt. A refused `OutboundRequest:Read` writes its denied
/// `auth.permission_required` row. A caller with own scope reads only their own requests.
///
/// READ OF A REQUEST THE STORE CANNOT PARSE (PR 1.9). When the checked read of one request
/// fetches a row that fails the checked parse (`RequestError::UnreadableRow`), the route reads the
/// classifying columns with the same scope; when they read, the request exists and is the
/// caller's to see but its row is not readable, and the answer is 422 `unreadable_row` (the id is
/// logged), so an operator can still cancel or abandon it by id. When they do not read either, it
/// is a store fault (503). A failed query (`RequestError::DbError`) is a store fault (503) without
/// that second read. A request the scope does not admit is never read in full or by its columns,
/// so it answers 404 exactly as an unknown id does, whatever its state and even when its row is
/// unreadable.
///
/// WHO READS WHAT. A caller holding `OutboundRequest:Read` reads the requests they submitted. A
/// caller who also holds `OutboundRequestAll:Read` reads every submitter's. Only the
/// Administrator role holds either by default, so the default is administrator-only. The scope is
/// applied in the store's own statements, before ordering and paging, so a page and its cursor
/// hold only the caller's rows. The attempts of a request are read after a scoped read admitted
/// it, with the same scope. Ownership is the account name stored when the request was submitted.
///
/// Every response is `Cache-Control: no-store, private`. Errors are the A4 envelope.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <httplib.h>
#include <nlohmann/json.hpp>
#include <yuzu/server/auth_types.hpp>

#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "outbound_enqueue_service.hpp"
#include "outbound_registry.hpp"
#include "outbound_request.hpp"
#include "outbound_request_read_scope.hpp"
#include "outbound_request_types.hpp"
#include "outbound_request_visibility.hpp" // ReadScopeFn
#include "outbound_submit_batch.hpp"
#include "outbound_submit_common.hpp"

namespace yuzu {
class MetricsRegistry;
}

namespace yuzu::server {

namespace outbound {

// --- the body of a submit ------------------------------------------------------------------------

/// Longest variable name a definition declares (outbound_request_definition.cpp holds it as a
/// literal; the bound here only has to be at least that).
inline constexpr std::size_t kVariableNameBytes = 64;
/// Bytes of a submit body that are not variables: the keys, the connection id, the pack and
/// definition ids, a caller key and a lifetime, with room.
inline constexpr std::size_t kSubmitEnvelopeBytes = 1024;
/// Worst-case JSON text of one variable: its name, a value of the longest allowed length with
/// every byte escaped as `\u00XX` (six bytes), and the quotes, colon and comma.
inline constexpr std::size_t kSubmitVariableWorstBytes =
    kVariableNameBytes + 6 * kMaxStringVariableBytes + 8;
/// The largest body of a submit. 1 MiB, derived below from the variable limits.
inline constexpr std::size_t kSubmitBodyMaxBytes = 1024u * 1024;
static_assert(kSubmitBodyMaxBytes >=
                  kSubmitEnvelopeBytes + kMaxVariablesPerDefinition * kSubmitVariableWorstBytes,
              "the body cap must admit the largest legal submit: every variable of a definition at "
              "its longest, every byte escaped");
static_assert(kSubmitBodyMaxBytes <= 2 * (kSubmitEnvelopeBytes +
                                          kMaxVariablesPerDefinition * kSubmitVariableWorstBytes),
              "the body cap is derived from the variable limits, not a round guess above them");
/// Most structural JSON values a submit body may hold (body_cap_policy.hpp carries the same
/// figure). A legal body holds about 40: one object, six keys, one object of at most 32 variables.
inline constexpr std::size_t kSubmitBodyMaxJsonValues = 1'000;
static_assert(kSubmitBodyMaxJsonValues >= kMaxVariablesPerDefinition + 16,
              "the value budget must admit a body with every variable");

/// The largest body of a batch. The same 1 MiB as a submit; the body-cap row of the batch path
/// (body_cap_policy.hpp) carries the same figure, with its own budget of
/// kBatchBodyMaxJsonValues values (outbound_submit_batch.hpp).
inline constexpr std::size_t kBatchBodyMaxBytes = kSubmitBodyMaxBytes;
// A full item counts 39 values: the item, its variables object, five commas between its six
// fields, 31 between its 32 variables and the comma that follows it. The call adds the object, the
// items array and the comma before `ttl_seconds`, less the comma after the last item: 3,902 for
// 100 full items.
static_assert(kBatchBodyMaxJsonValues >= kRestBatchMaxItems * (kMaxVariablesPerDefinition + 7) + 8,
              "the batch value budget must admit 100 items of every variable");
static_assert(kBatchBodyMaxJsonValues > kSubmitBodyMaxJsonValues);

/// A body read and judged for shape. The values are judged later, by the service.
struct SubmitBody {
    std::int64_t connection_id = 0;
    std::string pack;
    std::string definition_id;
    VariableValues variables; ///< strings on the wire; the definition gives each its type
    std::optional<std::string> caller_key;
    /// Optional; its charset and length are judged by the service (bad_ordering_key). A body that
    /// has one must have a caller key too (the parser refuses it as ordering_key_needs_caller_key).
    std::optional<std::string> ordering_key;
    std::optional<std::int64_t> ttl_seconds;
};

/// A refused body. `message` is fixed text naming at most a field, never a value. `reason` is the
/// closed token the answer carries: `bad_body`, `bad_ordering_key` for an ordering key that is not
/// a string, or `ordering_key_needs_caller_key` for an ordering key sent without a caller key.
struct SubmitBodyFault {
    std::string_view message;
    std::string_view reason = "bad_body";
};

/// Read `body` strictly: one JSON object, no duplicate key at any depth, no unknown key, no wrong
/// type (the variables are an object of strings; the connection id and the lifetime are integers;
/// the caller key and the ordering key are strings, and an ordering key comes with a caller key),
/// at most kSubmitBodyMaxBytes. It checks shape only; the enqueue service judges the values.
[[nodiscard]] std::expected<SubmitBody, SubmitBodyFault> parse_submit_body(std::string_view body);

// --- the answer for a request the checked parser refuses ----------------------------------------
inline constexpr std::string_view kUnreadableRowReason = "unreadable_row";
inline constexpr std::string_view kUnreadableRowMessage =
    "the request exists but its stored row cannot be read";
inline constexpr std::string_view kUnreadableRowRemediation =
    "cancel it, or resolve it with the action abandon, using its id; an answer that refuses the "
    "action names the state the request is in";

// --- views ---------------------------------------------------------------------------------------

/// One row of a list. Never the variables, the attempt token, the claim, the namespace key, the
/// caller key or a vendor reference. Timestamps are milliseconds since the epoch.
/// `connection_slug` empty = the connection is gone or could not be read: the field is omitted.
[[nodiscard]] nlohmann::json request_item_view(const RequestRecord& record,
                                               std::string_view connection_slug);

/// The full view of one request: the list fields and `submitter`, `generation`, `pack_version`,
/// `has_caller_key`, `has_ordering_key`, `blocked_by` (only when the store read it: the id of the
/// earlier request of the same connection, submitter and ordering key that holds this one back),
/// `payload_digest` (a prefix), `audit_pending`, `accepted_actions` (what an
/// operator may do with it now: `cancel` for a pending or retry_wait request, or for a `dead`
/// request that has an ordering key; `delivered`, `send_again` and `abandon` for one in
/// needs_resolution, without `send_again` while its check is open or after the check found more
/// than one row; `replay` for a dead one, except one on which a check found more than one row;
/// none otherwise),
/// `resolved_by_operator` (true when an operator's action set the latest reason: Yuzu did not
/// verify it), `check` and, when there is one, `external_ref`: untrusted vendor text, or the
/// reference an operator recorded, shown here only. Still no variables, token, claim or key.
///
/// `check` is present only when the sender's check of an unclear send is open, or when a check or
/// the duplicate look of a delivered request found more than one record (`duplicate_found`; a
/// delivered request has no open check, so it shows `open` false): `{open, duplicate_found}` and,
/// while it is open, `deadline_ms` (milliseconds since the epoch: when the check ends if it
/// has no usable answer; fixed when the unclear send is recorded).
/// The list rows (request_item_view) do not carry it.
[[nodiscard]] nlohmann::json request_view(const RequestRecord& record,
                                          std::string_view connection_slug);

/// The operator actions a request in `state` accepts, as the route and tool spell them. A `dead`
/// request accepts `replay`, and, when it carries an ordering key, `cancel` as well (it releases
/// the key). The list is by state alone, except that a request in needs_resolution whose check is
/// open, or found more than one row (`send_again_refused`), does not list `send_again`, and a
/// `dead` request on which a check found more than one row (`send_again_refused`) does not list
/// `replay`. A replay of a request whose data was removed when its retention period ended is still
/// refused as payload_expired.
[[nodiscard]] std::vector<std::string_view> accepted_actions(RequestState state,
                                                             bool has_ordering_key = false,
                                                             bool send_again_refused = false);

/// The attempts of a request as evidence for an operator: per attempt its number, the time the
/// send was recorded, its result and settle time when it has them, and `late_result`. Never vendor
/// text, a token or a variable. Timestamps are milliseconds since the epoch.
[[nodiscard]] nlohmann::json attempts_view(const std::vector<AttemptEvidence>& attempts);

} // namespace outbound

class OutboundRequestRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// The auditing permission gate (`require_permission`): writes 401/403/503 and returns false.
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;
    /// The MFA step-up gate: writes 401 and returns false when an enrolled caller's proof is
    /// stale. Empty = pass-through (a test seam; server.cpp always wires the shared closure).
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;

    /// The seams of the store and the service, so the routes run without a database.
    using SubmitFn = std::function<std::expected<outbound::Accepted, outbound::RequestError>(
        const outbound::SubmitRequest&)>;
    /// run_batch over the enqueue service (outbound_submit_batch.hpp).
    using BatchFn = std::function<outbound::BatchOutcome(
        const outbound::BatchArguments&, std::chrono::seconds ttl, const outbound::BatchCaller&)>;
    /// The attribution of a request (class, address, agent, session, role), as the audit rows of
    /// the other routes carry it. Empty = none recorded (a test seam; server.cpp wires it).
    using AttributionFn = std::function<outbound::SubmitAttribution(const httplib::Request&)>;
    using GetFn = std::function<std::expected<outbound::RequestRecord, outbound::RequestError>(
        std::string_view id, const outbound::RequestReadScope&)>;
    using ListFn = std::function<std::expected<outbound::ListPage, outbound::RequestError>(
        const outbound::RequestReadScope&, const outbound::ListFilter&,
        const std::optional<outbound::ListCursor>&, std::size_t limit)>;
    /// The slug of a connection id, or nullopt when it is gone or could not be read. Opens no
    /// credential.
    using SlugFn = std::function<std::optional<std::string>(std::int64_t connection_id)>;
    /// The attempts of a request (evidence of a needs_resolution request; PR 1.9), read with the
    /// scope the get resolved for itself.
    using AttemptsFn = std::function<std::expected<std::vector<outbound::AttemptEvidence>,
                                                   outbound::RequestError>(
        std::string_view id, const outbound::RequestReadScope&)>;
    /// The classifying columns of a request, read without parsing the rest of the row: answers
    /// whether a request the checked read refused exists (PR 1.9).
    using HeadFn = std::function<std::expected<outbound::RequestHead, outbound::RequestError>(
        std::string_view id, const outbound::RequestReadScope&)>;

    struct Deps {
        AuthFn auth_fn;
        AuditFn audit_fn;
        PermFn perm_fn;
        /// Same-site gate of the submit.
        WriteGate write_gate;
        StepUpFn step_up_fn;
        AttributionFn attribution_fn;
        SubmitFn submit_fn;
        /// Unset: a batch answers 503.
        BatchFn batch_fn;
        GetFn get_fn;
        ListFn list_fn;
        /// The scope of a read (outbound_request_visibility.hpp). A read answers 503 without it.
        outbound::ReadScopeFn read_scope_fn;
        SlugFn slug_fn;
        /// Answers whether the service and the request store are open. Empty = not ready (503).
        std::function<bool()> ready_fn;
        /// Nullable. Without it a needs_resolution request is shown with no attempt list.
        AttemptsFn attempts_fn;
        /// Nullable. Without it a read the store refuses answers as a store fault (503).
        HeadFn head_fn;
        /// Nullable. Counts the refusals the route makes itself under the three surface reasons of
        /// `yuzu_server_outbound_submit_refused_total` and pre-seeds them at zero.
        yuzu::MetricsRegistry* metrics{nullptr};
    };

    /// Production overload - wraps `httplib::Server&` in an HttplibRouteSink.
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload - used by tests (tests/unit/server/test_route_sink.hpp).
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    Deps deps_;
};

} // namespace yuzu::server
