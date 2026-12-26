#include "approvals_fragment_routes.hpp"

#include "approval_manager.hpp"
#include "approval_model.hpp" // reduced_bound_facts (the one reduced-row projection)
#include "approval_read_tier.hpp"
#include "approver_assurance.hpp"
#include "approvals_page_render.hpp"
#include "human_root.hpp"
#include "http_route_sink.hpp"
#include "refusal_log_throttle.hpp"
#include "instruction_store.hpp"
#include "outbound_submit_ticket.hpp" // approver_permission_for (the extra approver permission table)
#include "reserved_definition_id.hpp"
#include "web_utils.hpp" // html_escape

#include <httplib.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <ctime>
#include <set>
#include <expected>
#include <map>
#include <optional>
#include <string>

namespace yuzu::server::approvals_fragment {

namespace {

/// A 200 note. htmx drops 4xx/5xx bodies, so every non-happy answer of this fragment is a
/// 200 carrying one of these (`attr` is the machine-readable marker).
std::string note(std::string_view attr, std::string_view text) {
    std::string out = "<div class=\"empty-state\" ";
    out += attr;
    out += ">";
    out += html_escape(std::string(text));
    out += "</div>";
    return out;
}

/// Shown in place of the decision buttons while the person mapping cannot be read.
constexpr const char* kPersonUnknownHint =
    "Your person mapping could not be read, so the server cannot tell whether you may review "
    "this request. Try again shortly.";

/// The viewing session's relation to every listed ticket's submitter and excluded roots
/// (#6062, four-eyes P3), from ONE resolver read for the whole list, decided by the store's own
/// rule (`match_review_roots`, human_root.hpp, the rule `approve()` applies), so the page cannot
/// offer a button the store refuses or hide one it allows. A render hint only: the store
/// decides again on every approve and reject.
class ViewerRoots {
public:
    ViewerRoots(const HumanRootResolver& resolver, const std::string& viewer,
                const std::vector<Approval>& listed)
        : viewer_(viewer) {
        if (viewer_.empty())
            return;
        std::set<std::string> names{viewer_};
        for (const auto& a : listed) {
            names.insert(a.submitted_by);
            names.insert(a.excluded_roots.begin(), a.excluded_roots.end());
        }
        const std::vector<std::string> ordered(names.begin(), names.end());
        auto roots = resolver.resolve(ordered);
        if (roots.size() != ordered.size())
            return; // every lookup below then answers kUnknown
        for (auto& r : roots) {
            auto key = r.principal;
            roots_.emplace(std::move(key), std::move(r));
        }
    }

    /// An empty viewer (no session name) is nobody's root, as before P3.
    [[nodiscard]] ReviewRootMatch of(const Approval& a) const {
        if (viewer_.empty())
            return ReviewRootMatch{RootMatch::kDifferent, RootMatch::kDifferent};
        std::vector<HumanRoot> ordered;
        for (const auto& name : review_names(viewer_, a.submitted_by, a.excluded_roots)) {
            const auto it = roots_.find(name);
            if (it == roots_.end())
                return ReviewRootMatch{};
            ordered.push_back(it->second);
        }
        const auto expected = ordered.size();
        return match_review_roots(ordered, expected);
    }

private:
    std::string viewer_;
    std::map<std::string, HumanRoot> roots_;
};

/// The viewer is the submitter's human (#1821, four-eyes P3): the store refuses both verbs.
bool viewer_is_submitter(const ReviewRootMatch& m) { return m.submitter == RootMatch::kSame; }

/// The viewing session is one of `a`'s excluded roots (#6062) and so may not APPROVE it. It
/// gates Approve ONLY: the store lets an excluded root REJECT, so an excluded viewer is still
/// offered Reject (the way a designer withdraws a request). The submitter is different -
/// barred from both verbs. An UNREADABLE roots list names nobody, so it is not "excluded"
/// (the hint would give the wrong cause); it is unapprovable, below.
bool viewer_is_excluded(const Approval& a, const ReviewRootMatch& m) {
    return !a.excluded_roots_unreadable && m.excluded == RootMatch::kSame;
}

/// The mapping the SUBMITTER comparison needs could not be read (four-eyes P3, transient): the
/// store refuses BOTH verbs while that lasts (the submitter may not reject, and whether the
/// viewer is the submitter is unknown), so the page offers neither. An excluded root's mapping
/// does not belong here: it only bears on Approve (see `viewer_approve_hold`), and the store lets
/// a reject through, so the page must keep Reject.
bool viewer_person_unknown(const ReviewRootMatch& m) { return m.submitter == RootMatch::kUnknown; }

/// Why the person mapping withholds Approve while Reject stays (four-eyes P3), in the store's own
/// order (a permanent answer ahead of a transient one): kUndecidable when the submitter or an
/// excluded-root comparison can never be decided (the store refuses the approval for good and
/// lets a reject through; kUndecidableViewer when the viewer's own account is the only thing that
/// stops the approval, so another reviewer may approve; kUndecidableViewerOnly when the viewer's
/// account cannot be decided and the request side could not be read or the stored state cannot
/// be approved, so nothing is promised about another reviewer), kUnknown when an excluded root's
/// mapping could not be read for now. An UNREADABLE roots list names nobody; an unapprovable
/// stored state is also covered by `state_unapprovable`.
enum class ApproveHold { kNone, kUnknown, kUndecidable, kUndecidableViewer, kUndecidableViewerOnly };
ApproveHold viewer_approve_hold(const Approval& a, const ReviewRootMatch& m) {
    if (m.submitter == RootMatch::kUndecidable ||
        (!a.excluded_roots_unreadable && m.excluded == RootMatch::kUndecidable)) {
        if (m.undecidable_side == UndecidableSide::kReviewer && approval_state_is_approvable(a))
            return ApproveHold::kUndecidableViewer;
        if (m.undecidable_side == UndecidableSide::kReviewer ||
            m.undecidable_side == UndecidableSide::kReviewerBlocked)
            return ApproveHold::kUndecidableViewerOnly;
        return ApproveHold::kUndecidable;
    }
    if (!a.excluded_roots_unreadable && m.excluded == RootMatch::kUnknown)
        return ApproveHold::kUnknown;
    return ApproveHold::kNone;
}

constexpr const char* kApproveHoldUnknownHint =
    "The person mapping of this request's excluded reviewers could not be read, so Approve is "
    "unavailable for now. Try again shortly. You can still reject it.";
constexpr const char* kApproveHoldUndecidableHint =
    "The person mapping behind this request can never be decided, so it cannot be approved. "
    "You can still reject it.";
constexpr const char* kApproveHoldUndecidableViewerHint =
    "Your account cannot be resolved to a person, so you cannot approve this request. Another "
    "reviewer whose account resolves may approve it. You can still reject it.";
constexpr const char* kApproveHoldUndecidableViewerOnlyHint =
    "Your account cannot be resolved to a person, so you cannot approve this request. You can "
    "still reject it.";

/// The stored state of `a` is one `approve()` would refuse whoever asks (#6062): the frozen
/// request cannot be read, bounded or verified against its digest, or the excluded roots
/// cannot be read - decided by the store's own `approval_state_is_approvable`. The page then
/// withholds Approve and leaves Reject, the only way to clear the row. Logs with the id
/// prefix only, never the request: the id is a bearer capability (see ApprovalManager's
/// redact_id) and the request can be anything.
bool state_unapprovable(const Approval& a) {
    if (approval_state_is_approvable(a))
        return false;
    // A bad row is rendered on every page load and poll, in every status filter, so the line
    // is throttled per ticket (the repo's RefusalLogThrottle: one warn per id prefix per
    // minute, the rest demoted to debug). The page itself is unaffected.
    static RefusalLogThrottle throttle;
    const std::string prefix = a.id.substr(0, 8);
    if (throttle.should_warn(prefix))
        spdlog::warn("Approvals page: the stored request or excluded roots of ticket {}... "
                     "cannot be read or verified; Approve is withheld",
                     prefix);
    else
        spdlog::debug("Approvals page: ticket {}... is still not approvable", prefix);
    return true;
}

} // namespace

void register_approvals_fragment_routes(HttpRouteSink& sink, Deps deps) {
    sink.Get(
        "/fragments/approvals", [deps](const httplib::Request& req, httplib::Response& res) {
            auto session = deps.auth_fn(req, res);
            if (!session)
                return;
            // Gate on Approval:Read, mirroring the REST sibling GET /api/approvals
            // (#3040): this fragment renders the full approvals population
            // (submitted_by / status / scope_expression) and must not disclose it
            // to any authenticated session, only to Approval:Read holders (seeded
            // to Viewer). Approvals are workflow rows, not a per-agent fleet read, so
            // a bare require_permission is the gate here (not authorize_list_read), the
            // same gate every approval read carries. A BOUND ticket's frozen request
            // can name devices in its targets, and it is shown to any Approval:Read
            // holder under that same global gate - the REST v1 list/get and MCP
            // list_pending_approvals expose the very same request/digest/excluded_roots
            // through approval_row_json (#6062), so the page and the API twins agree on
            // who may see it. Confining a bound request by the viewer's management
            // groups would be a new decision, not an inherited one.
            if (!deps.perm_fn(req, res, "Approval", "Read")) {
                // The gate already wrote its 403 (and its audit row). htmx drops 4xx
                // bodies, so the panel would sit on "Loading..." forever: rewrite that
                // one status to a 200 note. Nothing from the gate's body (reason, role or
                // permission names) may reach the fragment. Any other status (401, 503)
                // is left exactly as the gate wrote it.
                if (res.status == 403) {
                    res.status = 200;
                    res.set_content(note("data-denied=\"true\"",
                                         operate_pages::kApprovalsDeniedNote),
                                    "text/html; charset=utf-8");
                }
                return;
            }

            // Filter: absent = every status for the tab, `pending` for the page; present
            // but empty = every status. Validated BEFORE the store is read, so a typo
            // answers "unknown filter" and never reads as an empty queue.
            const bool view_page = req.get_param_value("view") == "page";
            // Buttons are rendered only for a session the decide routes would accept on
            // class (#6061): an interactive human, non-engine session. A bearer / engine /
            // non-human viewer would only get a refusal, so the control is not offered.
            // This mirrors the route's check (the one shared predicate); the route stays
            // the authority.
            const bool approver_class_ok =
                approval::check_approver_class(*session) == approval::ApproverRefusal::kNone;
            std::string status = req.has_param("status") ? req.get_param_value("status")
                                                         : (view_page ? "pending" : "");
            const auto& allowed = ApprovalManager::allowed_status();
            if (!status.empty() && std::find(allowed.begin(), allowed.end(), status) == allowed.end()) {
                res.set_content(note("data-invalid=\"status\"",
                                     operate_pages::kApprovalsUnknownFilterNote),
                                "text/html; charset=utf-8");
                return;
            }

            if (!deps.approval_manager) {
                res.set_content("<div class=\"empty-state\">Not available</div>", "text/html");
                return;
            }

            // Checked read: a store failure is a degraded note, never "No approval
            // requests." (empty is not failed).
            auto listed = deps.approval_manager->query_checked(ApprovalQuery{.status = status});
            if (!listed) {
                res.set_content(note("data-degraded=\"store\"",
                                     operate_pages::kApprovalsDegradedNote),
                                "text/html; charset=utf-8");
                return;
            }

            // Read tier (#4654): resolved ONCE per request, whatever the rows are (a list of
            // history alone needs it too), through the same non-auditing probe as the JSON
            // surfaces. An unwired probe or an RBAC outage is its own degraded note
            // (`data-degraded="tier"`, not the store's) with no rows: never a reduced list on an
            // unknown answer.
            const auto authority = resolve_tier_authority(deps.tier_fn, req);
            if (!authority) {
                res.set_content(note("data-degraded=\"tier\"",
                                     operate_pages::kApprovalsTierUnavailableNote),
                                "text/html; charset=utf-8");
                return;
            }
            const auto tier_of = [&](const Approval& a) {
                return approval_read_tier(a.submitted_by, session->username, *authority);
            };

            // One probe per render, and only when some pending row is not the caller's own
            // (self-review is refused server-side whatever the grant). Never per row. Shared
            // by both views (#6061): the tab used to offer Approve/Reject on the class check
            // alone, so a Viewer-level approver-class session saw buttons the route would
            // refuse with a 403 the tab cannot surface.
            // One person-mapping read for the whole list (four-eyes P3), shared by this and both views.
            const ViewerRoots viewer_roots(deps.approval_manager->human_root_resolver(),
                                           session->username, listed->approvals);
            const bool decidable_row = std::any_of(
                listed->approvals.begin(), listed->approvals.end(), [&](const auto& a) {
                    // An excluded viewer still has Reject, so the row is decidable.
                    return a.status == "pending" && !viewer_is_submitter(viewer_roots.of(a));
                });
            const bool can_decide = approver_class_ok && decidable_row && deps.probe_perm_fn &&
                                    deps.probe_perm_fn(req, "Approval", "Approve");

            // A ticket of some definitions needs one more permission of its approver
            // (`approver_permission_for`, the table the decision route reads too). The probe runs
            // at most once per distinct permission per render and is cached; an unwired probe says
            // no. A render hint only: the decision route refuses either way.
            std::map<std::string, bool> extra_permission_probe;
            const auto row_decidable = [&](const std::string& definition_id) {
                const auto* extra = outbound::approver_permission_for(definition_id);
                if (extra == nullptr)
                    return true;
                const std::string key =
                    std::string{extra->securable} + ":" + std::string{extra->operation};
                const auto it = extra_permission_probe.find(key);
                if (it != extra_permission_probe.end())
                    return it->second;
                const bool held =
                    deps.probe_perm_fn && deps.probe_perm_fn(req, std::string{extra->securable},
                                                             std::string{extra->operation});
                extra_permission_probe.emplace(key, held);
                return held;
            };

            if (view_page) {
                operate_pages::NameLookupMemo names(operate_pages::instruction_name_resolver(deps.instruction_store));
                operate_pages::ApprovalListView view;
                view.truncated = listed->truncated;
                view.status_filter = status;
                // Display only (#6096): the age column subtracts a database-authored
                // submitted_at from this process's clock, so skew shifts the printed age.
                // No decision reads it.
                view.now = static_cast<int64_t>(std::time(nullptr));
                view.can_decide = can_decide;
                view.rows.reserve(listed->approvals.size());
                for (const auto& a : listed->approvals) {
                    operate_pages::ApprovalRowView row;
                    const bool reduced = is_reduced(tier_of(a));
                    row.id = a.id;
                    row.definition_id = a.definition_id;
                    row.name = operate_pages::approval_display_name(a.definition_id, names);
                    row.status = a.status;
                    row.submitted_by = a.submitted_by;
                    row.reviewed_by = a.reviewed_by;
                    row.submitted_at = a.submitted_at;
                    row.reviewed_at = a.reviewed_at;
                    const auto match = viewer_roots.of(a);
                    row.mine = viewer_is_submitter(match);
                    row.mcp = is_mcp_definition_id(a.definition_id);
                    row.request_digest = a.request_digest;
                    row.unapprovable = state_unapprovable(a);
                    row.can_decide = !can_decide || row_decidable(a.definition_id);
                    // A reduced row is built WITHOUT the four withheld fields (the renderer
                    // also ignores them on a redacted row), and `excluded` is one of them in
                    // effect: it would tell the reader whether they are named in the roots.
                    row.redacted = reduced;
                    if (reduced) {
                        // What the JSON reduced row keeps of a bound ticket, from the same
                        // projection (digest and target count; nothing of the request).
                        const auto facts = reduced_bound_facts(a);
                        row.request_digest = facts.request_digest;
                        row.target_count = facts.target_count;
                    } else {
                        row.scope_expression = a.scope_expression;
                        row.review_comment = a.review_comment;
                        row.request_json = a.request_json;
                        row.excluded = viewer_is_excluded(a, match);
                        row.person_unknown = !row.mine && viewer_person_unknown(match);
                        if (!row.mine && !row.person_unknown) {
                            const auto hold = viewer_approve_hold(a, match);
                            row.approve_hold =
                                hold == ApproveHold::kUndecidable         ? "undecidable"
                                : hold == ApproveHold::kUndecidableViewer ? "undecidable_viewer"
                                : hold == ApproveHold::kUndecidableViewerOnly
                                    ? "undecidable_viewer_only"
                                : hold == ApproveHold::kUnknown           ? "unknown"
                                                                          : "";
                        }
                    }
                    view.rows.push_back(std::move(row));
                }
                res.set_content(operate_pages::render_approvals_page(view),
                                "text/html; charset=utf-8");
                return;
            }

            const auto& approvals = listed->approvals;
            std::string html;
            if (approvals.empty()) {
                html = "<div class=\"empty-state\">No approval requests.</div>";
            } else {
                html = "<section class=\"panel\"><div class=\"hd\"><h2>Approvals</h2></div>"
                       "<div class=\"tw\"><table><thead><tr><th>ID</th><th>Status</th>"
                       "<th>Submitted By</th><th>Scope</th><th></th></tr></thead><tbody>";
                for (const auto& a : approvals) {
                    const bool reduced = is_reduced(tier_of(a));
                    auto status_cls = "status-" + a.status;
                    html += std::string("<tr") + (reduced ? " data-redacted=\"1\"" : "") +
                            "><td><code>" + html_escape(a.id.substr(0, 12)) +
                            "</code></td>"
                            "<td><span class=\"status-badge " +
                            status_cls + "\">" + html_escape(a.status) +
                            "</span></td>"
                            "<td>" +
                            html_escape(a.submitted_by) +
                            "</td>"
                            "<td><code>" +
                            html_escape(reduced ? std::string(operate_pages::kApprovalRedactedPlaceholder)
                                                : truncate_utf8(a.scope_expression,
                                                                operate_pages::kScopeAttrBytes)) +
                            "</code>";
                    if (!reduced && !a.request_json.empty()) {
                        // Bound ticket (#6062): the reviewer reads what is being approved.
                        // Text only, escaped; the raw JSON is never emitted.
                        html += "<details><summary>Request</summary><pre>" +
                                html_escape(operate_pages::summarize_bound_request(
                                    a.request_json, a.request_digest)) +
                                "</pre></details>";
                    }
                    if (reduced) {
                        // What the JSON reduced row keeps of a bound ticket: the definition id,
                        // the request digest and the target count, from the same projection
                        // (`reduced_bound_facts`). Nothing of the request itself, no <details>.
                        const auto facts = reduced_bound_facts(a);
                        if (facts.bound) {
                            html += "<div class=\"hint\">Bound request. Definition <code>" +
                                    html_escape(a.definition_id) + "</code>. " +
                                    (facts.target_count
                                         ? std::to_string(*facts.target_count) +
                                               (*facts.target_count == 1 ? " target" : " targets")
                                         : std::string("Target count unknown")) +
                                    ". Digest <code>" + html_escape(facts.request_digest) +
                                    "</code>.</div>";
                        }
                    }
                    html += "</td><td class=\"act\">";
                    const auto match = viewer_roots.of(a);
                    if (a.status == "pending") {
                        if (viewer_is_submitter(match)) {
                            // Self-review is denied server-side
                            // (ApprovalManager: "reviewer cannot be the
                            // same as the submitter") — don't render
                            // buttons that can only silently fail (#1821).
                            html += "<span class=\"hint\">"
                                    "You submitted this — another reviewer must "
                                    "approve</span>";
                        } else if (viewer_person_unknown(match)) {
                            html += std::string("<span class=\"hint\">") + kPersonUnknownHint +
                                    "</span>";
                        } else if (can_decide && !reduced && row_decidable(a.definition_id)) {
                            // Approve is withheld when the store would refuse it: the
                            // viewer is an excluded root, or the stored state cannot be
                            // approved (state_unapprovable). Reject stays in both cases.
                            const auto hold = viewer_approve_hold(a, match);
                            if (viewer_is_excluded(a, match))
                                html += "<span class=\"hint\">You are excluded from approving "
                                        "this request. You can still reject it.</span> ";
                            else if (hold != ApproveHold::kNone)
                                html += std::string("<span class=\"hint\">") +
                                        (hold == ApproveHold::kUndecidable
                                             ? kApproveHoldUndecidableHint
                                         : hold == ApproveHold::kUndecidableViewer
                                             ? kApproveHoldUndecidableViewerHint
                                         : hold == ApproveHold::kUndecidableViewerOnly
                                             ? kApproveHoldUndecidableViewerOnlyHint
                                             : kApproveHoldUnknownHint) +
                                        "</span> ";
                            // A scope clipped to kScopeAttrBytes cannot be read in full
                            // here either: no Approve, and the notice says where to read it.
                            if (operate_pages::scope_is_clipped(a.scope_expression))
                                html += "<span class=\"hint\">Scope clipped: it is " +
                                        std::to_string(a.scope_expression.size()) +
                                        " bytes and shown only in part. Approve is unavailable "
                                        "here. Read the full scope with GET /api/v1/approvals, "
                                        "then approve with POST /api/approvals/" +
                                        html_escape(a.id) +
                                        "/approve from a signed-in session. You can still "
                                        "reject it.</span> ";
                            if (!viewer_is_excluded(a, match) && hold == ApproveHold::kNone &&
                                !state_unapprovable(a) &&
                                !operate_pages::scope_is_clipped(a.scope_expression))
                                html += "<button class=\"btn btn-primary btn-sm\" "
                                        "hx-post=\"/api/approvals/" +
                                        a.id +
                                        "/approve\" hx-swap=\"none\">Approve</button> ";
                            html += "<button class=\"btn btn-danger btn-sm\" "
                                    "hx-post=\"/api/approvals/" +
                                    a.id +
                                    "/reject\" hx-swap=\"none\">Reject</button>";
                        }
                    }
                    html += "</td></tr>";
                }
                html += "</tbody></table></div></section>";
                // The decision POSTs answer JSON, which must not be swapped into the tab
                // (it replaced the table with raw JSON). The success HX-Trigger
                // `refreshApprovals` re-fetches this fragment through this listener.
                html += "<span hidden hx-get=\"/fragments/approvals\" "
                        "hx-trigger=\"refreshApprovals from:body\" "
                        "hx-target=\"#tab-approvals\" hx-swap=\"innerHTML\"></span>";
            }
            res.set_content(html, "text/html; charset=utf-8");
        });
}

} // namespace yuzu::server::approvals_fragment
