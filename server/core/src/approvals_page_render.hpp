#pragma once

/// @file approvals_page_render.hpp
/// Pure renderer for the Approvals page's request list (`GET /fragments/approvals?view=page`).
///
/// No store, no clock, no request: the route maps `Approval` rows into `ApprovalRowView`s
/// (resolving names, deciding `mine`/`mcp`) and passes `now` in, so everything here is a
/// string function that unit tests drive with plain values. Every value that reaches the
/// markup goes through `html_escape`.
///
/// Markup contract (O2 extends it, the page controller `yuzu-operate.js` reads it):
///   <div class="ops-list" data-state="ok|empty" data-count="N" data-pending="N|N+"
///        data-truncated="0|1">
///     <div class="tw"><table class="ap">... <tr class="row" data-*> ...</table></div>
///     [<div class="ops-foot hint">Showing the 100 most recent. ...</div>]
///   </div>
/// A row carries the whole request in `data-*` so the page's single detail panel is filled
/// from the selected row with no further request: scope (clipped to `kScopeAttrBytes`) and
/// reviewer comment appear ONLY there (`data-scope`, `data-comment`); the visible cell shows a
/// shorter clipped copy.
///
///
/// READ TIER (#4654): a row with `redacted` set is a REDUCED row (`approval_read_tier.hpp`): the
/// four withheld fields (the scope, the reviewer comment, the frozen request, the excluded roots)
/// appear NOWHERE in it, neither in a cell nor in a `data-*` attribute (`data-scope`,
/// `data-comment`, `data-request`, `data-scope-clipped`, `data-shortened` are all absent), the
/// scope cell shows `kApprovalRedactedPlaceholder`, and the row carries `data-redacted="1"`.
/// The renderer ignores those fields on a redacted row even if the caller filled them, so a
/// mapping slip in the route cannot leak them. A redacted bound row is told by a non-empty
/// `request_digest` (kept, as the JSON surfaces keep it) and carries `data-digest`, plus
/// `data-targets="N"` and an "N targets" tag when `target_count` is known (the JSON reduced
/// row's `target_count`).
///
/// A BOUND ticket (#6062: `request_json` non-empty) also carries `data-request`, a
/// plain-text rendering of what the reviewer is approving (definition name + hash,
/// targets, parameters, any other field), built by `summarize_bound_request` and escaped
/// like every other attribute, and `data-digest`, the frozen SHA-256. The raw JSON is
/// never emitted. `data-excluded="1"` marks a row the viewing session may not approve
/// because it is NAMED in the ticket's excluded roots (an unreadable list names nobody; that
/// row is `unapprovable`, below).
/// A bound row whose stored request cannot be read or bounded (`bound_request_is_readable`)
/// carries `data-unreadable="1"` and a `data-request` that is the fixed "do not approve"
/// notice; the controller offers Reject only.

#include "approval_request_limits.hpp" // kMaxRequestJsonBytes (no libpq)
#include "name_lookup_memo.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server::operate_pages {

/// The most scope text a row (or the legacy fragment's cell) ever carries in the markup: the
/// `data-scope` attribute holds the scope clipped to this, never in full. A ticket's scope is the
/// caller's canonical arguments, so an unbounded copy lets one ticket ship its whole body to
/// every load of the page. A BOUND ticket's whole request is capped at `kMaxRequestJsonBytes`
/// and the bound must stay strictly above that, so the approver always reads a bound ticket's
/// scope in full (a smaller clip could hide trailing arguments). Only an UNBOUND ticket from a
/// tool without its own bound can exceed it; such a row is marked `data-scope-clipped="<total
/// bytes>"`, the page shows a notice and withholds Approve (Reject stays), and the legacy
/// fragment does the same.
inline constexpr std::size_t kScopeAttrBytes = kMaxRequestJsonBytes + 1024;
static_assert(kScopeAttrBytes > kMaxRequestJsonBytes,
              "the scope clip must stay above the bound-request cap or an approver can be shown "
              "a bound ticket's scope with trailing arguments hidden");

/// Whether a ticket's scope would be clipped by `kScopeAttrBytes` (the approver cannot read it
/// in full, so Approve is withheld).
[[nodiscard]] inline bool scope_is_clipped(const std::string& scope) {
    return scope.size() > kScopeAttrBytes;
}

/// Shown where a reduced row's scope would be (the text the confined execution views use).
inline constexpr std::string_view kApprovalRedactedPlaceholder = "(redacted - confined view)";

struct ApprovalRowView {
    std::string id;
    std::string definition_id;
    std::string name; ///< display name: definition name, tool name for `mcp.*`, else the id
    std::string status;
    std::string submitted_by;
    std::string scope_expression;
    std::string reviewed_by;
    std::string review_comment;
    int64_t submitted_at{0};
    int64_t reviewed_at{0};
    /// The viewing session is the submitter's human (the same account, or two accounts the
    /// account-to-person mapping places on one person): the server refuses both verbs.
    bool mine{false};
    bool mcp{false};  ///< definition_id is in the reserved `mcp.` namespace
    /// The frozen request (#6062), raw JSON text as stored; EMPTY for an unbound ticket.
    /// Only `summarize_bound_request` ever reads it, and nothing emits it verbatim.
    std::string request_json;
    std::string request_digest; ///< lowercase hex SHA-256 of `request_json`; empty if unbound
    /// The viewing session may not approve this row: it is named in the ticket's excluded
    /// roots (the server refuses the approval either way).
    bool excluded{false};
    /// The stored state is one the store refuses to approve whoever asks (an unreadable or
    /// unverifiable request, unreadable excluded roots): the controller offers Reject only.
    /// Emitted as `data-unreadable="1"`, alongside the same flag derived from the request.
    bool unapprovable{false};
    /// Four-eyes P3: the person mapping the SUBMITTER comparison needs could not be read, so the
    /// server refuses a review (both verbs) while it lasts. Emitted as `data-person-unknown="1"`;
    /// the page then offers neither verb and shows why.
    bool person_unknown{false};
    /// Four-eyes P3: Approve (only) is withheld by the person mapping while Reject stays: "" (no
    /// hold), "unknown" (an excluded root's mapping could not be read: transient) or
    /// "undecidable" (a comparison no retry can decide: an ambiguous link, too many '#' splits, an
    /// invalid name; the request can only be rejected) or "undecidable_viewer" (only the viewer's
    /// own account is undecidable, so another reviewer may approve) or "undecidable_viewer_only"
    /// (the viewer's account is undecidable and the request is not otherwise approvable, so
    /// nothing is promised about another reviewer). Emitted as `data-approve-hold`. Not set
    /// with `person_unknown` (that one withholds both verbs).
    std::string approve_hold;
    /// The viewing session lacks a permission this row's ticket needs of its approver beyond
    /// Approval:Approve (`kApproverPermissions`, outbound_submit_ticket.hpp: an outbound submit
    /// ticket needs OutboundRequest:Execute). false is emitted as `data-can-decide="0"` on the row,
    /// which tells the page to offer neither Approve nor Reject; true emits nothing, so the page
    /// follows the list's own `data-can-decide`. A render hint only: the decision route refuses
    /// either way.
    bool can_decide{true};
    /// REDUCED row (#4654, see the contract above): the withheld fields are not rendered.
    bool redacted{false};
    /// Size of a reduced bound row's frozen `targets` array (`ReducedBoundFacts`, the JSON
    /// reduced row's `target_count`); unset when unknown (the JSON null). Read only on a
    /// redacted row: a full row's summary already lists its targets.
    std::optional<int64_t> target_count;
};

/// Plain-text rendering of a bound ticket's frozen request, for the detail panel and the
/// decision dialog. Pure; parses defensively and never throws.
///
/// Shape, one fact per line, in this ORDER:
///   Definition: <name>
///   Hash: <hash>
///   Targets (<n>):                    (an array: one value per line, indented)
///     <value>
///   Targets: <expression>             (or a single scope-expression string)
///   Parameters:
///     <key>: <value>
///   Definition fields:                (any other key inside `definition`)
///     <key>: <value>
///   Other fields:                     (any other top-level key)
///     <key>: <value>
///   Shortened: ...                    (only when anything above was cut)
///   Digest: sha256:<hex>
/// Each optional section has its OWN byte budget and says on its own line when it shows fewer
/// entries than the request holds ("... and N more not shown (section limit)"), so no section
/// can push another out of the summary: the Definition line (and, when `definition` is an object,
/// the Hash line) comes first and is never budgeted away, and every section keeps its heading
/// whatever another one holds. When `definition` is absent or not an object the Definition line
/// says so and there is no Hash line.
/// `definition` ({name, hash}), `targets` and `params` are the recognised keys; every OTHER
/// top-level key is listed under "Other fields", and every other key inside `definition`
/// under "Definition fields". A key beyond a section's entry cap or byte budget is not shown, but
/// is counted and the section says "... and N more not shown (section limit)"; a long VALUE is
/// cut and the summary says so. DISPLAY-SAFE by construction: every string and key is shown
/// JSON-escaped and ASCII-only except for the ellipsis that marks a cut value (a newline prints as `\n`; U+202E, U+2028,
/// U+2066 and every other non-ASCII character print as `\uXXXX`), and each value sits on a
/// line that starts with a fixed label, so a value can neither start a line of its own (a
/// second "Definition:" or "Digest:") nor reorder the text around it. Output is bounded (per
/// value, per section, total); when anything is cut the text says so on a "Shortened:" line
/// before the digest. A request that is not a JSON object yields a fixed "could not be read,
/// do not approve" notice. The summary is for ORIENTATION: the Digest line, over the exact
/// stored bytes, is what identifies the request.
[[nodiscard]] std::string summarize_bound_request(const std::string& request_json,
                                                  const std::string& request_digest);

/// `summarize_bound_request` plus whether the summary was CUT (a value over 512 bytes, a
/// section over its byte budget or 40 entries, or - never in practice, the section budgets sum
/// to less - the 6000-byte total) and whether the request was
/// readable at all. When `shortened`, the text itself carries a "Shortened:" line above
/// the digest, and the row carries `data-shortened="1"` so the decision dialog does not
/// claim the reviewer saw the whole effect.
struct BoundRequestSummary {
    std::string text;
    bool shortened{false};
    bool readable{false};
};
[[nodiscard]] BoundRequestSummary summarize_bound_request_detail(const std::string& request_json,
                                                                 const std::string& request_digest);

struct ApprovalListView {
    std::vector<ApprovalRowView> rows; ///< newest first, as the store returned them
    bool truncated{false};             ///< the store's list cap dropped older rows
    std::string status_filter;         ///< "" = every status
    int64_t now{0};                    ///< epoch seconds, for the relative ages
    bool can_decide{false};            ///< caller holds Approval:Approve (a render hint, not a gate)
};

/// Display name of a ticket: the tool name for an `mcp.*` ticket (no definition exists, the
/// resolver is not consulted), else the memoised definition name, else the id.
[[nodiscard]] std::string approval_display_name(const std::string& definition_id,
                                                NameLookupMemo& names);

/// The list fragment (see the contract above). `data-pending` is the number of pending rows
/// shown, suffixed `+` when the list was truncated and the filter can include pending rows
/// (a lower bound: older pending requests may exist).
[[nodiscard]] std::string render_approvals_page(const ApprovalListView& v);

inline constexpr std::string_view kApprovalsDegradedNote =
    "Approval store unavailable, retry shortly. This is not an empty queue.";
/// The store read succeeded but the reader's Approval:Approve answer (the read tier) could not
/// be decided, so no rows are shown: a different fault from the store note above (`data-degraded
/// ="tier"`, not `"store"`).
inline constexpr std::string_view kApprovalsTierUnavailableNote =
    "The reviewer-permission check could not be completed, retry shortly. This is not an empty "
    "queue.";
inline constexpr std::string_view kApprovalsDeniedNote =
    "You do not have permission to view approvals.";
inline constexpr std::string_view kApprovalsUnknownFilterNote = "Unknown filter.";

} // namespace yuzu::server::operate_pages
