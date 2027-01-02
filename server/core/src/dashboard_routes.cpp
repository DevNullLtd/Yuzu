#include "dashboard_routes.hpp"
#include <yuzu/server/auth.hpp>
#include "query_int_parse.hpp" // parse_query_int / strict_stoi / strict_stoll (#4644)

#include "dispatch_denial_text.hpp" // describe_dispatch_denial: the class behind the denied arm status (#7114)
#include "dispatch_destructive_gate.hpp" // PR6.0b: the shared Destructive targeting gate (#3685)
#include "on_behalf_guard.hpp"              // sanitize_for_log
#include "scope_attribute_guard.hpp" // E-1: unknown-attribute refusal for expression sends
#include "mcp_input_bounds.hpp"    // kExecInstrScopeMaxLen
#include "dispatch_target_shape.hpp" // kBroadcastScope (#2500), kReasonDestructiveUntargeted
#include "dispatch_zero_reach.hpp" // zero_reach_denial: the class of a chokepoint refusal (#9475)
#include "forensics_read_audit.hpp" // #4990: response.forensics.read
#include "rest_audit.hpp" // detail::try_persist_audit / emit_behavioral_audit (#3619)
#include "rest_a4_envelope_http.hpp" // detail::a4_error, make_correlation_id (#4027 REST twin)
#include "echo_tree_routes.hpp" // EchoRetentionPausedScan/EchoPausedSourceRow/echo_retention_paused_json (#4027)

#include <algorithm>
#include <chrono>
#include <cmath>
#include <ctime>
#include <format>
#include <regex>
#include <set>
#include <sstream>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <spdlog/spdlog.h>

#include "agent_registry.hpp" // provides detail::AgentRegistry
#include "event_bus.hpp"
#include "http_route_sink.hpp"
#include "instruction_store.hpp"
#include "management_group_store.hpp"
#include "response_query_params.hpp" // export_body_byte_cap (#4644, row 6a)
#include "response_store.hpp"
#include "response_templates_engine.hpp"
#include "visualization_engine.hpp"
#include "result_parsing.hpp"
#include "response_query_model.hpp"
#include "result_set_matcher.hpp" // result_schema_has_row_discriminator
#include "tag_store.hpp"
#include "web_utils.hpp"
#include "group_agent_count_preview.hpp"

namespace yuzu::server {

// -- Helper: clamp an integer to [lo, hi] -------------------------------------
static int clamp(int val, int lo, int hi) {
    return std::max(lo, std::min(val, hi));
}

// -- Helper: format epoch seconds as a coarse "Xd Yh ago" age -----------------
//
// Used by the Echo retention-paused list. Intentionally coarse: operators care
// about "this has been paused for days/hours" not seconds. Returns "—" for 0
// (sentinel for "never paused").
static std::string format_age(int64_t epoch_then, int64_t now_epoch) {
    if (epoch_then <= 0) return "—";
    int64_t delta = now_epoch - epoch_then;
    if (delta < 0) delta = 0;
    if (delta < 60) return std::format("{}s ago", delta);
    if (delta < 3600) return std::format("{}m ago", delta / 60);
    if (delta < 86400) return std::format("{}h {}m ago", delta / 3600, (delta % 3600) / 60);
    int64_t days = delta / 86400;
    int64_t hours = (delta % 86400) / 3600;
    if (days < 30) return std::format("{}d {}h ago", days, hours);
    return std::format("{}d ago", days);
}

// -- Helper: format epoch seconds as ISO-ish "YYYY-MM-DD HH:MM UTC" -----------
static std::string format_utc(int64_t epoch_secs) {
    if (epoch_secs <= 0) return "—";
    std::time_t t = static_cast<std::time_t>(epoch_secs);
    std::tm tm_val{};
#ifdef _WIN32
    gmtime_s(&tm_val, &t);
#else
    gmtime_r(&t, &tm_val);
#endif
    return std::format("{:04}-{:02}-{:02} {:02}:{:02} UTC",
                        tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                        tm_val.tm_hour, tm_val.tm_min);
}

// -- Helper: epoch-seconds "now" for human-facing age math ---------------------
static int64_t now_epoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch()).count();
}

// -- Helper: strict int from query param --------------------------------------
// Absent => `def`. Present-but-malformed (trailing garbage, empty, overflow) => nullopt,
// and the caller answers 400: a page size that silently became the default is a
// different, valid-looking query (#4644).
static std::optional<int> param_int(const httplib::Request& req, const char* name, int def) {
    if (!req.has_param(name)) return def;
    return yuzu::server::parse_query_int<int>(req.get_param_value(name));
}

// -- Helper: column index by name (case-insensitive, excl. Agent col) ---------
static int col_index_for_name(const std::vector<std::string>& cols, const std::string& name) {
    // cols[0] is "Agent" — field indices are 0-based starting after Agent
    for (size_t i = 1; i < cols.size(); ++i) {
        auto& c = cols[i];
        if (c.size() == name.size() &&
            std::equal(c.begin(), c.end(), name.begin(),
                       [](char a, char b) { return std::tolower(a) == std::tolower(b); })) {
            return static_cast<int>(i - 1); // field index (0-based, excl. Agent)
        }
    }
    return -1;
}

// -- Helper: does any exact-value facet filter exceed the ingest bound? (#5623) ----
// A facet value over kMaxFacetValueBytes is not indexed in newly stored responses (rows an older
// server stored may still match), so such a filter may match nothing; the results page says so
// rather than let an empty table read as "no agent has this value".
/// #4990: the results fragment when the caller's Forensics-tier decision could not be made (an
/// unavailable authorization read). A visible banner in the table body and the summary slot, the
/// same treatment as a store degrade: never the empty or "no results match your filters" state,
/// which would read as a genuine zero-match answer.
static std::string render_forensics_unknown_results() {
    return "<tbody id=\"results-tbody\"><tr><td colspan=\"99\" "
           "class=\"empty-state result-degrade-banner\" data-forensics-tier-unknown=\"true\">"
           "<b>Results unavailable.</b> The permission check for this view could not be "
           "completed. This is <b>not</b> \"no results\"; retry shortly.</td></tr></tbody>"
           "<div id=\"result-summary\" hx-swap-oob=\"true\">"
           "<span class=\"result-degrade-banner\">permission check incomplete; count "
           "unavailable</span></div>";
}

/// The results fragment when the definition could not be read: its columns and filters are unknown,
/// so nothing is shown rather than rows that look filtered, or none.
static std::string render_definition_unreadable_results() {
    return "<tbody id=\"results-tbody\"><tr><td colspan=\"99\" "
           "class=\"empty-state result-degrade-banner\"><b>Results unavailable.</b> The "
           "instruction definition could not be read. This is <b>not</b> \"no results\"; "
           "retry shortly.</td></tr></tbody>"
           "<div id=\"result-summary\" hx-swap-oob=\"true\">"
           "<span class=\"result-degrade-banner\">definition unreadable; count "
           "unavailable</span></div>";
}

/// `HX-Trigger` value for a refused group creation. The Create Group form is hx-swap="none", so a
/// 4xx body and HX-Retarget are never displayed; the page's toast channel is the only signal the
/// operator gets. @p message is always a static string, never request data. Built with the JSON
/// library so a quote in the text can never break the header.
static std::string refusal_toast_header(const char* message) {
    const nlohmann::ordered_json trigger = {
        {"showToast", {{"message", message}, {"level", "error"}}}};
    return trigger.dump(-1, ' ', true, nlohmann::ordered_json::error_handler_t::replace);
}

/// The Echo re-enable/purge refusal when the `attempted` audit row cannot be stored (#3619): the
/// body text and the toast (htmx does not swap a 5xx body on the Echo page, so the toast is what
/// the operator sees).
static constexpr const char* kEchoAuditRefusal =
    "The audit record could not be stored, so nothing was sent. Retry once the audit store "
    "recovers.";

/// The Echo re-enable/purge body for "not yours" and "not connected" alike (one constant, so the
/// two cannot drift into an existence oracle): a per-device scoped denial returns it verbatim.
static constexpr const char* kEchoAgentNotReachableHtml =
    "<span class=\"echo-row-error\">Agent not reachable.</span>";

/// The toast for an Echo re-enable/purge refused because authorization could not be evaluated
/// (a static string): htmx does not swap a 5xx body on the Echo page (see kEchoAuditRefusal), so
/// the toast is what the operator sees.
static constexpr const char* kEchoAuthorizationUnavailable =
    "Authorization could not be checked, so nothing was sent. Retry shortly.";

/// #2540: one probe of the per-device scoped-permission chokepoint for an Echo re-enable/purge.
/// FAIL CLOSED: an unwired gate is `Unavailable`. The gate reports its own refusal class (a
/// definitive denial, a session that ended, an authorization it could not evaluate, or a degraded
/// authorization read), so the caller never reads a status or a store to tell them apart and
/// admits only on `Admitted`. The gate is handed a throwaway Response (it writes its own refusal
/// and its own `auth.scoped_permission_required` audit row into whatever it is given).
static ScopedGateOutcome probe_echo_scoped_perm(const DashboardRoutes::ScopedPermFn& gate,
                                                const httplib::Request& req, const char* type,
                                                const char* op, const std::string& device_id) {
    if (!gate)
        return ScopedGateOutcome::Unavailable;
    httplib::Response probe;
    return gate(req, probe, type, op, device_id);
}

/// Writes the refusal for a non-admitted #2540 probe: 503 with an error toast when authorization
/// could not be evaluated (an outage is not a missing grant, and it must not read as the 404), else
/// the 404-collapse body, identical to the offline case so a denial cannot enumerate devices.
static void write_echo_scoped_refusal(httplib::Response& res, ScopedGateOutcome outcome) {
    if (echo_source::could_not_evaluate(outcome)) {
        res.status = 503;
        res.set_header("HX-Trigger", refusal_toast_header(kEchoAuthorizationUnavailable));
        res.set_content("<span class=\"echo-row-error\">Authorization unavailable.</span>",
                        "text/html; charset=utf-8");
        return;
    }
    res.status = 404;
    res.set_content(kEchoAgentNotReachableHtml, "text/html; charset=utf-8");
}

/// #7114: answer an Echo re-enable/purge whose dispatch was REFUSED by the chokepoint (the
/// outcome's `denied`) instead of reaching nobody. Returns the reason token for the audit detail
/// and the metric `result`.
///
/// 403 for the permission-class reasons (Forbidden, ApprovalRequired, AnonymousOperator,
/// KillSwitched: `describe_dispatch_denial`'s kPermissionDenied class). 500 for Unclassified /
/// Ambiguous, DELIBERATELY unlike `describe_dispatch_denial`'s kInvalidParams (REST 400): the
/// (plugin, action) pair here is a SERVER literal ("echo","configure" / "echo","purge_source"),
/// so a catalogue miss is a server catalogue fault, not a caller mistake.
static std::string respond_echo_dispatch_denied(httplib::Response& res,
                                                const detail::DispatchDenial& denial,
                                                std::string_view action) {
    const std::string token(detail::to_string(denial.reason));
    const auto text = describe_dispatch_denial(denial.reason, "echo", std::string(action), denial,
                                               DenialSurface::kRest);
    res.status = text.cls == DispatchDenialClass::kPermissionDenied ? 403 : 500;
    // A grant verdict reads "Not permitted"; a refusal that is not one (the two four-eyes
    // reasons) takes the shared wording of its cause, so the operator is not sent to look for a
    // missing grant. The wording holds only server literals and the pair named above.
    const std::string message = is_grant_verdict(denial.reason)
                                    ? "Not permitted: " + token
                                    : text.message + ". " + text.remediation;
    // The Echo page swaps no 4xx/5xx body: the toast is what the operator sees.
    res.set_header("HX-Trigger", refusal_toast_header(message.c_str()));
    res.set_content("<span class=\"echo-row-error\" data-reason=\"" + token + "\">" +
                        html_escape(message) + "</span>",
                    "text/html; charset=utf-8");
    return token;
}

/// The result-context span for a command the dispatch chokepoint refused for the caller (#7114),
/// shared by the execute console and the Echo SQL console. `token` is a closed constexpr set
/// (`detail::to_string(DispatchDenialReason)`), safe in markup. 200 with an error span, like every
/// other refusal of these consoles (htmx swaps no 4xx body).
static std::string not_permitted_result_span(const std::string& token) {
    return "<span id=\"result-context\" hx-swap-oob=\"true\""
           " class=\"result-context is-error\" data-reason=\"" + token + "\">" +
           html_escape("Not permitted: " + token +
                       ". The dispatch chokepoint refused this command for you; nothing was "
                       "sent.") +
           "</span>";
}

/// The result-context span for ANY chokepoint refusal of the execute console, by the refusal's
/// class (ADR-3011, GOV-B1, closes #9475): a permission refusal is the
/// `not_permitted_result_span` above; a caller mistake (a secret reference that is not configured)
/// or a server fault (a secret that could not be read) says what it is, with the shared remediation,
/// never "Not permitted". `plugin` and `action` are the operator's own text, so the message is
/// escaped; the token is the closed `to_string(DispatchDenialReason)` set.
static std::string denial_result_span(const detail::DispatchDenial& denial,
                                      const std::string& plugin, const std::string& action) {
    const std::string token(detail::to_string(denial.reason));
    if (is_grant_verdict(denial.reason))
        return not_permitted_result_span(token);
    const auto text =
        describe_dispatch_denial(denial.reason, plugin, action, denial, DenialSurface::kRest);
    return "<span id=\"result-context\" hx-swap-oob=\"true\""
           " class=\"result-context is-error\" data-reason=\"" + token + "\">" +
           html_escape(text.message + ". " + text.remediation + " Nothing was sent.") + "</span>";
}

/// The toast when create_group itself fails (a store error, or a same-name group created
/// concurrently after the duplicate check). Constant text: no store or caller data.
static constexpr const char* kGroupCreateFailed =
    "The group could not be created. Nothing was created. Retry shortly.";

/// The refusal sentence for a group set cut by the read cap (toast and body say the same thing).
static constexpr const char* kGroupPartialRefusal =
    "The result set was cut by the read cap, so the agent list is partial. "
    "Nothing was created. Narrow the filters or the Search term and try again.";

/// The toast for a Search term the caller may not use (Response:Read refused or unavailable).
static constexpr const char* kSearchAdmissionRefusal =
    "The Search term could not be used: reading responses is not permitted or the permission "
    "check is unavailable.";

/// Intersects @p ids with the caller's visible @p scope (nullopt = sees all); returns how many
/// ids were dropped. The intersection the group POST and the preview's Search-term path share:
/// both read unscoped (the Search predicate runs in the server), so they scope after the read.
/// The filters-only preview scopes in SQL (`facet_agent_count`) instead.
static std::size_t keep_visible(std::vector<std::string>& ids,
                                const std::optional<std::vector<std::string>>& scope) {
    if (!scope)
        return 0;
    const std::unordered_set<std::string> scope_set(scope->begin(), scope->end());
    const auto before = ids.size();
    std::erase_if(ids, [&scope_set](const std::string& id) { return !scope_set.contains(id); });
    return before - ids.size();
}

static bool any_filter_value_too_long(const std::vector<FacetFilter>& filters) {
    return std::any_of(filters.begin(), filters.end(),
                       [](const FacetFilter& f) { return facet_filter_value_over_bound(f.value); });
}

/// Parse CLI-style "plugin action key=val key2=\"quoted val\"" into command + params.
static std::pair<std::string, std::unordered_map<std::string, std::string>>
parse_instruction_params(const std::string& text) {
    std::unordered_map<std::string, std::string> params;
    std::string command;

    size_t pos = 0;
    size_t len = text.size();

    while (pos < len) {
        // Skip whitespace
        while (pos < len && text[pos] == ' ') ++pos;
        if (pos >= len) break;

        // Look ahead to find '=' in this token
        size_t scan = pos;
        while (scan < len && text[scan] != ' ' && text[scan] != '=') ++scan;

        if (scan < len && text[scan] == '=' && scan > pos) {
            // key=value pair — key is lowercase, value preserves case
            std::string key = text.substr(pos, scan - pos);
            for (auto& c : key) c = static_cast<char>(std::tolower(c));
            ++scan; // skip '='

            std::string val;
            if (scan < len && text[scan] == '"') {
                // Quoted value: read until closing quote
                ++scan;
                size_t close = text.find('"', scan);
                if (close == std::string::npos) close = len;
                val = text.substr(scan, close - scan);
                pos = (close < len) ? close + 1 : len;
            } else {
                // Unquoted value: read until space
                size_t vstart = scan;
                while (scan < len && text[scan] != ' ') ++scan;
                val = text.substr(vstart, scan - vstart);
                pos = scan;
            }
            params[key] = val;
        } else {
            // Regular word — part of the command
            size_t end = pos;
            while (end < len && text[end] != ' ') ++end;
            if (!command.empty()) command += ' ';
            command += text.substr(pos, end - pos);
            pos = end;
        }
    }
    return {command, params};
}

bool DashboardRoutes::refuse_cross_site_write(const httplib::Request& req,
                                              httplib::Response& res) const {
    const auto session = auth_fn_(req, res); // writes its own 401 when there is no session
    if (!session)
        return true;
    if (!browser_write_is_cross_site(session->auth_source, req.get_header_value("Host"),
                                     req.get_header_value("Origin"),
                                     req.get_header_value("Referer"), csrf_trusted_origins_))
        return false;
    audit_or_flag(req, res, "csrf.denied", "denied", "Endpoint", "dashboard",
                  "cross-site or header-less browser write refused");
    res.status = 403;
    res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                    " class=\"result-context is-error\" data-reason=\"csrf_cross_origin\">"
                    "Cross-site request refused. Nothing was sent.</span>",
                    "text/html; charset=utf-8");
    return true;
}

bool DashboardRoutes::audit_attempted(const httplib::Request& req, httplib::Response& res,
                                      const std::string& action, const std::string& target_type,
                                      const std::string& target_id, const std::string& detail_text,
                                      const std::string& refusal_html, const char* toast) const {
    // `persist_audit_fn_ &&` first: an unwired sink is a refusal here, never audit-off (the
    // kernel alone would read an empty sink as "audit disabled, proceed").
    if (persist_audit_fn_ && detail::try_persist_audit(persist_audit_fn_, req, action, "attempted",
                                                       target_type, target_id, detail_text))
        return true;
    res.status = 503;
    if (!res.has_header("Sec-Audit-Failed")) // a set-and-proceed row may already have set it
        res.set_header("Sec-Audit-Failed", "true");
    if (toast)
        res.set_header("HX-Trigger", refusal_toast_header(toast));
    res.set_content(refusal_html, "text/html; charset=utf-8");
    return false;
}

void DashboardRoutes::audit_or_flag(const httplib::Request& req, httplib::Response& res,
                                    const std::string& action, const std::string& result,
                                    const std::string& target_type, const std::string& target_id,
                                    const std::string& detail_text) const {
    (void)detail::emit_behavioral_audit(audit_fn_, req, res, action, result, target_type,
                                        target_id, detail_text);
}

bool DashboardRoutes::admit_search_read(const httplib::Request& req,
                                        httplib::Response& res) const {
    if (!fleet_read_fn_) {
        spdlog::error("group Search path: fleet_read_fn_ unwired -- misconfigured call site; "
                      "failing closed");
        res.status = 503;
        res.set_header("HX-Trigger", refusal_toast_header(kSearchAdmissionRefusal));
        res.set_content("<span class=\"feedback-error\">Service unavailable.</span>",
                        "text/html; charset=utf-8");
        return false;
    }
    // On a refusal the gate has already written the A4 error body and status; the form never
    // swaps a 4xx/5xx body, so the toast is the operator's only signal.
    if (fleet_read_fn_(req, res, "Response", "Read").admitted)
        return true;
    res.set_header("HX-Trigger", refusal_toast_header(kSearchAdmissionRefusal));
    return false;
}

// ---------------------------------------------------------------------------
// register_routes
// ---------------------------------------------------------------------------

// httplib::Server& overload — wraps the server in an HttplibRouteSink and
// delegates, so production registration and the in-process test registration
// run the exact same handler-construction code (#1786).
void DashboardRoutes::register_routes(httplib::Server& svr,
                                       AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
                                       ResponseStore* response_store,
                                       ManagementGroupStore* mgmt_group_store,
                                       detail::AgentRegistry* registry, TagStore* tag_store,
                                       detail::EventBus* event_bus,
                                       AgentsJsonFn agents_json_fn,
                                       DispatchFn dispatch_fn,
                                       CallerFn caller_fn,
                                       ResolveFn resolve_fn,
                                       yuzu::MetricsRegistry* metrics,
                                       InstructionStore* instruction_store,
                                       VisibleSetFn visible_set_fn) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(auth_fn), std::move(perm_fn), std::move(audit_fn),
                    response_store, mgmt_group_store, registry, tag_store, event_bus,
                    std::move(agents_json_fn), std::move(dispatch_fn), std::move(caller_fn),
                    std::move(resolve_fn), metrics, instruction_store,
                    std::move(visible_set_fn));
}

void DashboardRoutes::register_routes(HttpRouteSink& sink,
                                       AuthFn auth_fn, PermFn perm_fn, AuditFn audit_fn,
                                       ResponseStore* response_store,
                                       ManagementGroupStore* mgmt_group_store,
                                       detail::AgentRegistry* registry, TagStore* tag_store,
                                       detail::EventBus* event_bus,
                                       AgentsJsonFn agents_json_fn,
                                       DispatchFn dispatch_fn,
                                       CallerFn caller_fn,
                                       ResolveFn resolve_fn,
                                       yuzu::MetricsRegistry* metrics,
                                       InstructionStore* instruction_store,
                                       VisibleSetFn visible_set_fn) {
    auth_fn_ = std::move(auth_fn);
    perm_fn_ = std::move(perm_fn);
    audit_fn_ = std::move(audit_fn);
    response_store_ = response_store;
    mgmt_group_store_ = mgmt_group_store;
    registry_ = registry;
    tag_store_ = tag_store;
    event_bus_ = event_bus;
    agents_json_fn_ = std::move(agents_json_fn);
    dispatch_fn_ = std::move(dispatch_fn);
    caller_fn_ = std::move(caller_fn);
    resolve_fn_ = std::move(resolve_fn);
    metrics_ = metrics;
    instruction_store_ = instruction_store;
    visible_set_fn_ = std::move(visible_set_fn);

    // Phase 15.A — issue #547 metric registrations. The design doc
    // (docs/echo-dashboard.md §7) defines the catalog; PR-A implements the
    // two that are operational today (the rest land with their owning PRs).
    if (metrics_) {
        metrics_->describe(
            "yuzu_echo_dashboard_view_total",
            "Operator views of the Echo dashboard fragments by frame and result.",
            "counter");
        metrics_->describe(
            "yuzu_echo_retention_paused_devices",
            "Number of devices currently reporting a paused Echo source, by source name. "
            "Holds the last complete scan's value: a scan cut by the response-read cap does "
            "not update it.",
            "gauge");
        metrics_->describe(
            "yuzu_echo_scan_dispatched_total",
            "Operator-triggered echo.status scans dispatched by result (success / "
            "rate_limited / no_visible_agents / no_connected_agents / denied, or the "
            "chokepoint's refusal reason when the dispatch itself was refused: unclassified / "
            "ambiguous / anonymous_operator / forbidden / approval_required / kill_switched / "
            "secret_not_configured / secret_unavailable / secret_not_utf8 / "
            "second_person_required / four_eyes_state_unknown).",
            "counter");
        // yuzu_echo_source_reenable_total / yuzu_echo_source_purge_total: described and every
        // {result, surface} series created at 0 by the shared Echo action rules. This one call
        // also describes and seeds the REST purge's surface="rest" series: RestApiV1 writes
        // them but never describes or seeds them, so this call must keep running on the
        // registry REST uses (server.cpp passes the one registry to both).
        echo_source::describe_and_seed(*metrics_);
    }

    // -- GET /fragments/results -----------------------------------------------
    sink.Get("/fragments/results",
            [this](const httplib::Request& req, httplib::Response& res) {
                // #1712 / #3290 Phase 2 — migrated onto require_fleet_read
                // (fleet_read_fn_), mirroring query_installed_software: the
                // gate is now the SOLE authorization check (never stacked
                // with perm_fn_ — the BLOCKING defect require_fleet_read's
                // own doc comment warns against).
                if (!fleet_read_fn_) {
                    spdlog::error("/fragments/results: fleet_read_fn_ unwired — "
                                  "misconfigured call site; failing closed");
                    res.status = 503;
                    res.set_content(
                        "<tbody id=\"results-tbody\"><tr><td class=\"empty-state\">"
                        "Service unavailable.</td></tr></tbody>",
                        "text/html; charset=utf-8");
                    return;
                }
                auto gate = fleet_read_fn_(req, res, "Response", "Read");
                if (!gate.admitted)
                    return; // gate already wrote the A4 error body + status
                            // (JSON — same shape perm_fn_'s require_permission
                            // already wrote on this route pre-migration; not a
                            // content-type change for an HTMX consumer).

                auto command_id = req.get_param_value("command_id");
                auto plugin = req.get_param_value("plugin");
                if (command_id.empty() || plugin.empty()) {
                    res.status = 400;
                    res.set_content(
                        "<tbody id=\"results-tbody\"><tr><td class=\"empty-state\">"
                        "Missing command_id or plugin.</td></tr></tbody>",
                        "text/html; charset=utf-8");
                    return;
                }

                // Hardening (governance F-3): treat ?dir= as evidence the
                // operator set sort intent. Without this, a URL of
                // ?template_id=X&dir=desc silently overrides the operator's
                // chosen direction with whatever the template carries.
                bool sort_explicit = req.has_param("sort") || req.has_param("dir");
                auto sort_col = req.get_param_value("sort");
                auto sort_dir = req.get_param_value("dir");
                if (sort_col.empty()) sort_col = "agent";
                if (sort_dir.empty()) sort_dir = "asc";

                const auto page_opt = param_int(req, "page", 1);
                const auto per_page_opt = param_int(req, "per_page", 50);
                if (!page_opt || !per_page_opt) {
                    res.status = 400;
                    res.set_content(detail::a4_error(res, "invalid numeric query parameter"),
                                    "application/json");
                    return;
                }
                int page = clamp(*page_opt, 1, 100000);
                int per_page = clamp(*per_page_opt, 10, 200);

                auto text_query = req.get_param_value("q");
                // #5638: the operator's per-request opt-out of the View's authored equals
                // defaults (the filter bar's "View without saved filters" checkbox). It never
                // drops a filter the operator set.
                const bool view_filters_off = req.get_param_value("view_filters") == "off";
                // #6075: the SSE-driven summary refresh. Same live filters as the table, but it
                // must not close an open Create Group form (#5669 below).
                const bool background_refresh = req.get_param_value("refresh") == "1";

                // Issue #587: when the dispatcher knew the definition_id
                // (e.g. an instruction text resolved to a definition with
                // spec.visualization), it propagates here so the chart
                // deck is re-rendered as an OOB swap alongside the tbody.
                static const std::regex kIdRegex{"^[A-Za-z0-9._-]{1,128}$"};
                std::string definition_id;
                if (req.has_param("definition_id")) {
                    auto raw = req.get_param_value("definition_id");
                    if (std::regex_match(raw, kIdRegex))
                        definition_id = raw;
                    // Silently drop malformed values rather than 400 — this
                    // is an OOB enrichment, not a primary contract; the
                    // results table still renders.
                }

                // One read for the whole request: the filter names, the View defaults and the
                // rendered columns cannot disagree. A failed read renders as unavailable below.
                const DefinitionRead definition = read_definition(definition_id);
                auto filters = parse_filters(req, filter_columns(plugin, definition));
                bool filters_explicit = !filters.empty();

                // Issue #254 (Phase 8.2) — response template resolution.
                // When the operator picks a template from the dropdown,
                // the chosen template_id arrives here. We resolve it
                // against the definition and use its sort/filter/columns
                // as defaults for any axis the URL did not explicitly
                // override. Operator URL state always wins.
                std::string template_id;
                std::vector<std::string> visible_columns;
                static const std::regex kTplIdRegex{"^[A-Za-z0-9_-]{1,64}$"};
                if (req.has_param("template_id")) {
                    auto raw = req.get_param_value("template_id");
                    if (std::regex_match(raw, kTplIdRegex)) template_id = raw;
                }
                if (!template_id.empty() && definition && *definition) {
                    const auto& def = **definition;
                    ResponseTemplatesEngine engine;
                    std::vector<ResponseTemplate> templates;
                    if (auto parsed = engine.parse(def.response_templates_spec); parsed)
                        templates = std::move(*parsed);
                    auto resolved =
                        engine.resolve(templates, template_id, def.result_schema, def.plugin);
                    // Sort default — only when URL didn't supply one.
                    if (!sort_explicit && !resolved.sort_column.empty()) {
                        // The dashboard sort param uses lowercased,
                        // space-as-underscore column keys (matches
                        // the convention in render_results below).
                        const std::string key = mangle_column_key(resolved.sort_column);
                        sort_col = key;
                        sort_dir = resolved.sort_dir.empty() ? "asc" : resolved.sort_dir;
                    }
                    // Filter defaults — only the equals-op filters
                    // map onto FacetFilter's exact-match contract.
                    // Other ops (contains/starts_with/...) are
                    // honoured by REST consumers but not auto-applied
                    // by the dashboard for now.
                    if (!filters_explicit && !view_filters_off) {
                        auto render_cols = columns_of(plugin, definition);
                        for (const auto& tf : resolved.filters) {
                            if (tf.op != "equals")
                                continue;
                            int col_idx = col_index_for_name(render_cols, tf.column);
                            if (col_idx < 0)
                                continue;
                            FacetFilter f;
                            f.col_idx = col_idx;
                            f.value = tf.value;
                            filters.push_back(std::move(f));
                        }
                    }
                    visible_columns = resolved.columns;
                }

                // #4990: derived after the Response:Read gate (never writes a response); the
                // filter narrows the rows, facets and counts below to what the caller may read.
                const auto tier_resolved =
                    tier_filter_for(req, forensics_visibility_fn_, forensics_plugins_);
                if (!tier_resolved) {
                    // Unknown: a visible notice, never the empty or "no results" state (#4990).
                    // An operator-driven refusal also closes the Create Group form (#5669): it
                    // was built for filters this refusal has just replaced.
                    auto refusal = render_forensics_unknown_results();
                    if (!background_refresh)
                        refusal += "<div id=\"group-form-slot\" hx-swap-oob=\"true\"></div>";
                    res.set_content(refusal, "text/html; charset=utf-8");
                    return;
                }
                const ResponseTierFilter& tier = *tier_resolved;
                ForensicsServed served;
                // The background refresh reads for its counts and renders the summary, pager and
                // header only: it carries NO stored rows (rows_omitted), so it has none to audit and
                // leaves no response.forensics.read row. `refresh=1` is a plain query parameter any
                // caller can send, which is why the rows are omitted server-side rather than just
                // discarded by the page (swap none): nothing is read out unaudited.
                auto html = render_results(
                    command_id, tier, plugin, sort_col, sort_dir, page, per_page, filters,
                    text_query, definition_id, template_id, visible_columns, gate.scope,
                    background_refresh ? nullptr : &served, background_refresh, &definition);
                // #5669: every operator-driven results response empties the Create Group slot --
                // the form it holds was built for the previous filters. The background refresh
                // carries the same live filters the table shows, so it leaves the form alone.
                if (!background_refresh)
                    html += "<div id=\"group-form-slot\" hx-swap-oob=\"true\"></div>";
                // #4990: a page that shows Forensics-tier rows leaves its own separately countable
                // row. Set-and-proceed like the neighboring dashboard fragments: a persist failure
                // shows as `Sec-Audit-Failed` and never blanks the operator's view.
                (void)emit_forensics_read_audit(persist_audit_fn_, req, res, served, command_id,
                                                ForensicsSurface::kDashboard);
                res.set_content(html, "text/html; charset=utf-8");
            });

    // -- GET /fragments/results/filter-bar ------------------------------------
    sink.Get("/fragments/results/filter-bar",
            [this](const httplib::Request& req, httplib::Response& res) {
                // Flat gate (ADR-0017 PR-B admission migration onto
                // require_list_read/authorize_list_read is out of scope
                // here): a caller whose only Response:Read grant is
                // management-group-scoped is still denied at this line
                // (require_list_read's documented non-composition,
                // auth_routes.hpp).
                if (!perm_fn_(req, res, "Response", "Read")) return;
                auto session = auth_fn_(req, res);
                if (!session) return;

                auto command_id = req.get_param_value("command_id");
                auto plugin = req.get_param_value("plugin");
                if (command_id.empty() || plugin.empty()) {
                    res.status = 400;
                    res.set_content("<div id=\"filter-bar\"></div>",
                                    "text/html; charset=utf-8");
                    return;
                }

                static const std::regex kIdRegex{"^[A-Za-z0-9._-]{1,128}$"};
                std::string definition_id;
                if (req.has_param("definition_id")) {
                    auto raw = req.get_param_value("definition_id");
                    if (std::regex_match(raw, kIdRegex))
                        definition_id = raw;
                }
                static const std::regex kTplIdRegex{"^[A-Za-z0-9_-]{1,64}$"};
                std::string template_id;
                if (req.has_param("template_id")) {
                    auto raw = req.get_param_value("template_id");
                    if (std::regex_match(raw, kTplIdRegex)) template_id = raw;
                }

                // #4990: derived after the Response:Read gate; facet options come from the
                // rows the caller may read, so a filtered value is not offered.
                const auto tier_resolved =
                    tier_filter_for(req, forensics_visibility_fn_, forensics_plugins_);
                if (!tier_resolved) {
                    res.set_header("Cache-Control", "no-store, private");
                    res.set_header("Vary", "Cookie");
                    res.set_content(
                        "<div id=\"filter-bar\" class=\"filter-bar result-degrade-banner\">"
                        "<b>Filters unavailable.</b> The permission check for this view could "
                        "not be completed. This is <b>not</b> \"no filters\"; retry "
                        "shortly.</div>",
                        "text/html; charset=utf-8");
                    return;
                }
                const ResponseTierFilter& tier = *tier_resolved;
                auto html = render_filter_bar(command_id, tier, plugin, definition_id, template_id,
                                              session->username, auth::is_elevated(*session));
                // The body is now principal-specific (confined per caller's
                // visible scope) rather than fleet-common, so an unpartitioned
                // shared cache would replay one operator's facet values to
                // another — same guard the per-operator Echo fragments use.
                res.set_header("Cache-Control", "no-store, private");
                res.set_header("Vary", "Cookie");
                res.set_content(html, "text/html; charset=utf-8");
            });

    // -- GET /fragments/executions/{id}/visualization (issue #253) ------------
    //
    // HTMX placeholder for instruction-response chart cards. Lives here
    // (next to /fragments/results) rather than in server.cpp so the
    // dashboard fragment surface is in one file. Closes arch-S6 / #589.
    //
    // Returns either:
    //   * a `<div class="yuzu-chart-deck">` containing one
    //     `<div data-yuzu-chart-url="...&index=K">` per configured chart
    //     (issue #587 — definitions may declare multiple charts) that the
    //     yuzu-charts.js auto-render hook (htmx:afterSettle) populates,
    //   * an empty body when the definition is missing or has no
    //     visualization configured (so the dashboard suppresses the
    //     deck entirely rather than showing a "no data" placeholder).
    //
    // Securable: Response:Read — sibling parity with /fragments/results
    // and the /api/v1/executions/{id}/visualization REST endpoint.
    sink.Get(R"(/fragments/executions/([A-Za-z0-9._-]+)/visualization)",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (!perm_fn_(req, res, "Response", "Read")) return;
                auto execution_id = req.matches[1].str();
                std::string definition_id;
                if (req.has_param("definition_id"))
                    definition_id = req.get_param_value("definition_id");
                // Validate definition_id with the same character set the
                // path-bound execution_id uses. Closes sec-H1: without
                // this check a value containing `"` or `>` would break
                // out of the `data-yuzu-chart-url` attribute below
                // (reflected XSS).
                static const std::regex kIdRegex{"^[A-Za-z0-9._-]{1,128}$"};
                if (execution_id.empty() || definition_id.empty() ||
                    !std::regex_match(definition_id, kIdRegex)) {
                    res.status = 400;
                    res.set_content(
                        R"(<div class="yuzu-chart-empty">Missing or malformed execution id or definition_id.</div>)",
                        "text/html; charset=utf-8");
                    return;
                }
                // Pre-flight count: skip the entire deck when no chart is
                // configured. count() handles both legacy single-object
                // and canonical array shapes.
                int chart_count = 0;
                if (instruction_store_ && instruction_store_->is_open()) {
                    // ADR-0058: a DB-error outer result leaves chart_count at 0 (deck
                    // skipped below), same as a not-found inner optional did pre-migration.
                    auto def_result = instruction_store_->get_definition(definition_id);
                    if (def_result && *def_result)
                        chart_count = VisualizationEngine::count((*def_result)->visualization_spec);
                }
                if (chart_count <= 0) {
                    res.set_content("", "text/html; charset=utf-8");
                    return;
                }

                // Both ids regex-bounded by this point — safe to embed
                // verbatim into the attribute value. One placeholder per
                // chart; yuzu-charts.js fetches each independently so a
                // slow/failed render of one chart doesn't block siblings.
                // Use `&amp;` (not raw `&`) inside HTML attribute values for
                // strict HTML5 conformance and consistency with render_results
                // base_url emission. Closes governance C-14 / sec-F5 / UP-36.
                std::string html = R"(<div class="yuzu-chart-deck">)";
                for (int i = 0; i < chart_count; ++i) {
                    html += R"(<div class="yuzu-chart-card" data-yuzu-chart-url=")";
                    html += "/api/v1/executions/" + execution_id
                          + "/visualization?definition_id=" + definition_id
                          + "&amp;index=" + std::to_string(i);
                    html += R"("></div>)";
                }
                html += "</div>";
                res.set_content(html, "text/html; charset=utf-8");
            });

    // -- GET /fragments/create-group-form -------------------------------------
    sink.Get("/fragments/create-group-form",
            [this](const httplib::Request& req, httplib::Response& res) {
                // Flat ManagementGroup:Write admission stays until ADR-0017
                // PR-B; management-group-scoped Response:Read is applied only
                // as a filter below and does not compose into this gate
                // (auth_routes.hpp). A Search term (#5700) additionally needs
                // the results table's own Response:Read admission, because it
                // matches stored output content (admit_search_read); the
                // filters-only path keeps this gate alone.
                if (!perm_fn_(req, res, "ManagementGroup", "Write")) return;
                auto session = auth_fn_(req, res);
                if (!session) return;

                // #5700: the results page's Search term is part of the group definition.
                const auto text_query = req.get_param_value("q");
                if (!text_query.empty() && !admit_search_read(req, res)) return;

                auto command_id = req.get_param_value("command_id");
                auto plugin = req.get_param_value("plugin");
                auto filters = parse_filters(req, columns_for_plugin(plugin));
                // JIT-elevated: full-fleet view, not a username-derived RBAC
                // re-check that can't see the session's live elevation (see
                // render_filter_bar's identical comment).
                auto agent_scope = resolve_visible_scope(*session);

                // nullopt (unwired store, or filters.empty() with no store
                // call attempted) renders the same as a genuine store
                // degrade — #2691 finding #7 is specifically that a REAL
                // degrade must not render as "0 agents", not that the
                // no-store/no-filter cases need a NEW distinction from it.
                std::optional<int64_t> agent_count;
                bool partial = false;
                if (response_store_ && (!filters.empty() || !text_query.empty())) {
                    // #4990: after the ManagementGroup:Write gate; the tier filter alone closes
                    // the Forensics half (the Response:Read admission is added only for a Search
                    // term, above). Unknown leaves `agent_count` empty: the form then says the count is
                    // unavailable, never a number computed over a partial row set.
                    if (const auto tier =
                            tier_filter_for(req, forensics_visibility_fn_, forensics_plugins_)) {
                        if (text_query.empty()) {
                            agent_count = response_store_->facet_agent_count(
                                command_id, *tier, filters, agent_scope);
                        } else if (auto match = agents_matching_text(command_id, *tier, plugin,
                                                                      filters, text_query)) {
                            // Same scope intersection the POST applies before it counts.
                            keep_visible(match->ids, agent_scope);
                            agent_count = static_cast<int64_t>(match->ids.size());
                            partial = match->truncated;
                        }
                    }
                }
                else if (filters.empty() && text_query.empty())
                    agent_count = 0; // genuine: no filter → no scoped count

                auto html = render_create_group_form(command_id, plugin, filters,
                                                      agent_count, text_query, partial);
                // Same cross-operator shared-cache concern as filter-bar above.
                res.set_header("Cache-Control", "no-store, private");
                res.set_header("Vary", "Cookie");
                res.set_content(html, "text/html; charset=utf-8");
            });

    // -- POST /api/dashboard/group-from-results -------------------------------
    sink.Post("/api/dashboard/group-from-results",
             [this](const httplib::Request& req, httplib::Response& res) {
                 // Flat ManagementGroup:Write admission stays until ADR-0017
                 // PR-B; management-group-scoped Response:Read is applied only
                 // as a filter below and does not compose into this gate
                 // (auth_routes.hpp). A Search term (#5700) additionally needs
                 // the results table's own Response:Read admission, because it
                 // matches stored output content (admit_search_read); the
                 // filters-only path keeps this gate alone. The Search term's
                 // admission and the Forensics tier are decided AGAIN after the
                 // `attempted` audit row (#7112), as are the session and this gate.
                 if (!perm_fn_(req, res, "ManagementGroup", "Write")) return;
                 auto session = auth_fn_(req, res);
                 if (!session) return;

                 // CSRF same-site gate (parity with the Echo re-enable/purge
                 // fragments; defense-in-depth on top of SameSite=Lax, which
                 // does not stop a same-site sibling origin). This route
                 // materialises management-group membership and had no such
                 // gate — pre-existing gap, closed here.
                 {
                     const std::string origin = req.get_header_value("Origin");
                     const std::string referer = req.get_header_value("Referer");
                     const bool same_site =
                         !(origin.empty() && referer.empty()) &&
                         origin_is_same_site(req.get_header_value("Host"), origin, referer,
                                             csrf_trusted_origins_);
                     if (!same_site) {
                         audit_or_flag(req, res, "group.create_from_results", "denied",
                                       "ManagementGroup", "", "csrf_cross_origin");
                         res.status = 403;
                         res.set_header("HX-Retarget", "#group-form-slot");
                         res.set_content(
                             "<span class=\"feedback-error\">Cross-origin request refused.</span>",
                             "text/html; charset=utf-8");
                         return;
                     }
                 }

                 auto group_name = extract_form_value(req.body, "group_name");
                 auto command_id = extract_form_value(req.body, "command_id");
                 auto plugin = extract_form_value(req.body, "plugin");
                 // #5700: the Search term is part of the group definition. Read from the parsed
                 // parameters only: `extract_form_value` is an unanchored substring scan (#2527), so
                 // a field whose name merely ends in `q` would be read as the Search term.
                 const auto text_query = req.get_param_value("q");
                 // After the same-site gate, before any store read or the visible-scope resolve.
                 if (!text_query.empty() && !admit_search_read(req, res)) return;

                 if (group_name.empty()) {
                     res.status = 400;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_content(
                         "<span class=\"feedback-error\">Group name is required.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // Reconstruct filters from form
                 auto filters = parse_filters(req, columns_for_plugin(plugin));

                 if (!response_store_ || !mgmt_group_store_) {
                     res.status = 500;
                     res.set_content(
                         "<span class=\"feedback-error\">Server not configured.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // The three refusals of the derivation below. Local responders, because the
                 // re-decision after the `attempted` row (#7112) answers the same cases with the
                 // same text: a refusal must read identically before and after the row. The form
                 // is hx-swap="none", so a 4xx/5xx body and HX-Retarget are never shown; the
                 // page's toast channel (an HX-Trigger showToast event, rendered with textContent)
                 // is the operator's only signal. Every message is a constant: no caller or
                 // plugin data.
                 const auto respond_tier_unknown = [&res] {
                     // Answered 200 (htmx drops a 4xx/5xx body); the body carries the same text for
                     // every caller, htmx simply does not display it. The planned REST and MCP
                     // twins (#2146) must NOT copy this 200: they answer the shared retryable A4
                     // 503 (`respond_forensics_tier_unknown`, with `retry_after_ms`), as the
                     // read-side twin does.
                     res.set_header("HX-Trigger", refusal_toast_header(
                         "The permission check for this action could not be completed. "
                         "Nothing was created. Retry shortly."));
                     res.set_content(
                         "<span class=\"feedback-error\">"
                         "The permission check for this action could not be completed. "
                         "Nothing was created. Retry shortly.</span>",
                         "text/html; charset=utf-8");
                 };
                 const auto respond_store_unreadable = [&res] {
                     res.status = 503;
                     res.set_header("HX-Trigger", refusal_toast_header(
                         "Agent count unavailable. The response store could not be read. "
                         "Nothing was created. Retry shortly."));
                     res.set_content(
                         "<span class=\"feedback-error\">"
                         "Agent count unavailable — the response store could not be read. "
                         "Retry shortly.</span>",
                         "text/html; charset=utf-8");
                 };
                 const auto respond_read_cut = [&res] {
                     // The read behind the set was cut by the read cap, so the set is partial: a
                     // group is never materialised from it.
                     res.status = 422;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_header("HX-Trigger", refusal_toast_header(kGroupPartialRefusal));
                     res.set_content(std::string("<span class=\"feedback-error\">") +
                                         kGroupPartialRefusal + "</span>",
                                     "text/html; charset=utf-8");
                 };

                 // The agents behind this group definition under @p t, the Forensics tier decision
                 // the read runs under. A Search term narrows the set by the same per-line
                 // predicate the results table renders (agents_matching_text); filters alone keep
                 // the facet-index lookup. nullopt = the store is degraded; `truncated` = the read
                 // was cut by the read cap, so the set is partial.
                 const auto derive = [&](const ResponseTierFilter& t) -> std::optional<TextMatch> {
                     if (text_query.empty()) {
                         if (auto ids = response_store_->facet_agent_ids(command_id, t, filters))
                             return TextMatch{std::move(*ids), false};
                         return std::nullopt;
                     }
                     return agents_matching_text(command_id, t, plugin, filters, text_query);
                 };

                 // Get matching agent IDs from faceted index. #2691 (Doomgoose
                 // finding #7): a degraded read must not read as "no agents
                 // match" — that's a wrong-result-presented-as-correct claim on
                 // a write-adjacent action (it would tell the operator their
                 // filters are bad when the store just couldn't be read).
                 // #4990: after the ManagementGroup:Write gate and the same-site gate; the tier
                 // filter alone closes the Forensics half, so the membership this materializes
                 // never reflects rows the caller may not read.
                 const auto tier = tier_filter_for(req, forensics_visibility_fn_, forensics_plugins_);
                 if (!tier) {
                     // Unknown: this action materializes membership, so it refuses outright rather
                     // than proceeding on a filter computed from a partial answer (#4990).
                     respond_tier_unknown();
                     return;
                 }
                 auto derived = derive(*tier);
                 if (!derived.has_value()) {
                     respond_store_unreadable();
                     return;
                 }
                 if (derived->truncated) {
                     respond_read_cut();
                     return;
                 }
                 auto& agent_ids = derived->ids;

                 // D2: intersect against the caller's Response:Read-visible
                 // scope before the empty check — the raw (unscoped) list
                 // never reaches the caller, and an all-dropped result falls
                 // straight into the pre-existing 422 below rather than a
                 // bespoke error. JIT-elevated: full-fleet view (see
                 // render_filter_bar's identical comment).
                 auto agent_scope = resolve_visible_scope(*session);
                 if (const auto dropped = keep_visible(agent_ids, agent_scope); dropped > 0) {
                     // target_type "Execution" matches the existing response.read
                     // denied-row convention (server.cpp's aggregate surface), not
                     // "Response" — so SIEM rules filtering on the established
                     // taxonomy see this row too.
                     audit_or_flag(req, res, "response.read", "denied", "Execution", command_id,
                                   "scope_dropped=" + std::to_string(dropped) +
                                       " surface=group_from_results");
                 }

                 if (agent_ids.empty()) {
                     res.status = 422;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_header("HX-Trigger", refusal_toast_header(
                         "No agents match the current filters. Nothing was created."));
                     // #5623: when a filter value is over the ingest bound the empty set may be
                     // an undercount; say so (static text, never the value). Status unchanged.
                     std::string why = "No agents match the current filters.";
                     if (any_filter_value_too_long(filters))
                         why += " A filter value is longer than " +
                                std::to_string(kMaxFacetValueBytes) +
                                " bytes; values that long are not indexed in newly stored "
                                "responses, so this may be an undercount.";
                     res.set_content("<span class=\"feedback-error\">" + why + "</span>",
                                     "text/html; charset=utf-8");
                     return;
                 }

                 // Check for duplicate name
                 auto existing = mgmt_group_store_->find_group_by_name(group_name);
                 if (existing) {
                     res.status = 400;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_header("HX-Trigger", refusal_toast_header(
                         "A group with that name already exists. Nothing was created."));
                     res.set_content(
                         "<span class=\"feedback-error\">"
                         "A group with that name already exists.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // ADR-0033 section 9, "no audit row, no mutation" (#3619): materialising a
                 // group is a mutation, so its `attempted` row is stored before create_group and
                 // every refusal above returned first (none burns a row). The form is
                 // hx-swap="none", so the toast is the operator's only view of a refusal.
                 static constexpr const char* kGroupAuditRefusal =
                     "The audit record could not be stored. Nothing was created. Retry once the "
                     "audit store recovers.";
                 // #7076: one correlation id is the LAST token of the `attempted` detail and of
                 // every row this request writes after it, so an outcome pairs with its attempt
                 // even when two requests name the same group; rows before this point carry none.
                 // The group name is operator text and always precedes the token.
                 const std::string cid_token = " cid=" + detail::make_correlation_id();
                 if (!audit_attempted(req, res, "group.create_from_results", "ManagementGroup", "",
                                      group_name + " (" + std::to_string(agent_ids.size()) +
                                          " agents from " + command_id + ")" +
                                          (text_query.empty() ? "" : " text_query=1") + cid_token,
                                      std::string("<span class=\"feedback-error\" "
                                                  "data-reason=\"audit_unavailable\">") +
                                          kGroupAuditRefusal + "</span>",
                                      kGroupAuditRefusal))
                     return;

                 // UP-5 (#3619): the attempted row can wait on the audit pool, so everything the
                 // set was derived under is decided again, in this order: the session (a revoked
                 // elevation or an invalidated session must not survive in the copy taken before
                 // the wait), ManagementGroup:Write, the Search term's Response:Read, the
                 // Forensics tier (#7112), and last visibility, resolved from the fresh session,
                 // narrowing the set to what the caller may see NOW. Every refusal is the
                 // `attempted` row's `failure` outcome and carries its correlation id.
                 const auto fresh_session = auth_fn_(req, res); // writes its own 401 when gone
                 if (!fresh_session) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "", "session_revoked" + cid_token);
                     return;
                 }
                 // The flat ManagementGroup:Write admission above ran before the wait too, so it
                 // is decided again for the re-authenticated session: a grant revoked during the
                 // wait creates nothing (#3619 review). The gate writes its own 403.
                 if (!perm_fn_(req, res, "ManagementGroup", "Write")) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "",
                                   "permission_revoked name=" + group_name + cid_token);
                     return;
                 }
                 // #7112: the two admissions the membership was derived under are decided again,
                 // in this order, because a grant withdrawn during the wait must not leave rows in
                 // the group that the caller may no longer read. First the Search term's own
                 // Response:Read admission (its gate writes its own refusal and toast).
                 if (!text_query.empty() && !admit_search_read(req, res)) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "",
                                   "response_read_revoked name=" + group_name + cid_token);
                     return;
                 }
                 // Then the Forensics tier. Unknown refuses (as before the row); a known tier
                 // never refuses by itself.
                 const auto fresh_tier =
                     tier_filter_for(req, forensics_visibility_fn_, forensics_plugins_);
                 if (!fresh_tier) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "", "forensics_tier_unknown" + cid_token);
                     respond_tier_unknown();
                     return;
                 }
                 // The set is derived again ONLY when the tier narrowed (a Forensics:Read grant
                 // withdrawn, or a surface that lost its plugin set), and then under the narrower
                 // tier, so the group never keeps an agent that only a withdrawn grant matched. An
                 // unchanged or wider tier performs no second read: the first read already
                 // contains everything the caller may read now.
                 if ((fresh_tier->restricts() && !tier->restricts()) ||
                     (fresh_tier->refuses_every_row() && !tier->refuses_every_row())) {
                     auto fresh = derive(*fresh_tier);
                     if (!fresh.has_value()) {
                         audit_or_flag(req, res, "group.create_from_results", "failure",
                                       "ManagementGroup", "", "reread_unreadable" + cid_token);
                         respond_store_unreadable();
                         return;
                     }
                     if (fresh->truncated) {
                         audit_or_flag(req, res, "group.create_from_results", "failure",
                                       "ManagementGroup", "", "reread_truncated" + cid_token);
                         respond_read_cut();
                         return;
                     }
                     keep_visible(agent_ids,
                                  std::optional<std::vector<std::string>>{std::move(fresh->ids)});
                 }
                 agent_scope = resolve_visible_scope(*fresh_session);
                 if (const auto dropped = keep_visible(agent_ids, agent_scope); dropped > 0) {
                     audit_or_flag(req, res, "response.read", "denied", "Execution", command_id,
                                   "scope_dropped=" + std::to_string(dropped) +
                                       " surface=group_from_results phase=post_attempted" +
                                       cid_token);
                 }
                 if (agent_ids.empty()) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "", "scope_revoked" + cid_token);
                     res.status = 422;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_header("HX-Trigger", refusal_toast_header(
                         "No agents match the current filters. Nothing was created."));
                     res.set_content("<span class=\"feedback-error\">"
                                     "No agents match the current filters.</span>",
                                     "text/html; charset=utf-8");
                     return;
                 }

                 // Create the static group
                 ManagementGroup mg;
                 mg.name = group_name;
                 mg.description = "Created from filtered results (command " +
                                  command_id + ")";
                 mg.membership_type = "static";
                 mg.created_by = fresh_session->username;
                 auto group_result = mgmt_group_store_->create_group(mg);
                 if (!group_result) {
                     // The attempted row above is stored, so it gets an outcome (#3619). It
                     // names the group: there is no group id to pair it by (Gate 8 UP-13).
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", "",
                                   "create_failed name=" + group_name + cid_token);
                     res.status = 500;
                     // The form is hx-swap="none": without the toast the operator sees nothing
                     // (a same-name race lost to a concurrent create lands here).
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_header("HX-Trigger", refusal_toast_header(kGroupCreateFailed));
                     res.set_content(
                         "<span class=\"feedback-error\">"
                         "Failed to create group: " +
                         html_escape(group_result.error()) + "</span>",
                         "text/html; charset=utf-8");
                     return;
                 }
                 auto& group_id = *group_result;

                 // Add all matching agents as static members. A partial
                 // failure must not be swallowed — the group already exists
                 // (no rollback), so silently reporting full-count success
                 // would leave the operator with an honestly-under-populated
                 // group and no signal to review it.
                 std::size_t added = 0;
                 std::size_t failed = 0;
                 for (const auto& aid : agent_ids) {
                     if (mgmt_group_store_->add_member(group_id, aid)) {
                         ++added;
                     } else {
                         ++failed;
                     }
                 }

                 if (failed > 0) {
                     audit_or_flag(req, res, "group.create_from_results", "failure",
                                   "ManagementGroup", group_id,
                                   "partial_materialisation added=" + std::to_string(added) +
                                       " failed=" + std::to_string(failed) + cid_token);
                     res.status = 500;
                     res.set_header("HX-Retarget", "#group-form-slot");
                     res.set_content(
                         "<span class=\"feedback-error\">Group '" + html_escape(group_name) +
                             "' was created but only " + std::to_string(added) + " of " +
                             std::to_string(agent_ids.size()) +
                             " agents could be added. Review the group's membership before "
                             "use.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 audit_or_flag(req, res, "group.create_from_results", "success",
                               "ManagementGroup", group_id,
                               group_name + " (" + std::to_string(agent_ids.size()) +
                                   " agents from " + command_id + ")" +
                                   (text_query.empty() ? "" : " text_query=1") + cid_token);

                 // Response: no body, side-effects via HX-Trigger headers
                 // The header is built with the JSON library, never by concatenation: the
                 // operator-supplied name may hold a quote, a backslash, a control character,
                 // a CR/LF (httplib drops a header value carrying one) or non-ASCII bytes,
                 // any of which would otherwise leave the group created but the operator
                 // with no confirmation and no list refresh. `ensure_ascii` keeps the header
                 // 7-bit, `replace` turns invalid UTF-8 into U+FFFD instead of throwing, and
                 // the ordered type keeps the key order of the hand-built header.
                 // The toast renders its message with textContent, so no HTML escaping.
                 // The name has no length bound in this handler or in the store, and every
                 // non-ASCII byte becomes a six-byte \uXXXX escape, so the echoed name is cut
                 // at 80 bytes (a cut inside a UTF-8 sequence becomes U+FFFD) to keep the
                 // header far under any proxy header limit; the group list shows the full name.
                 constexpr std::size_t kToastNameBytes = 80;
                 const std::string toast_name =
                     group_name.size() > kToastNameBytes
                         ? group_name.substr(0, kToastNameBytes) + "..."
                         : group_name;
                 const nlohmann::ordered_json trigger = {
                     {"showToast",
                      {{"message", "Group '" + toast_name + "' created with " +
                                       std::to_string(agent_ids.size()) + " agents"},
                       {"level", "success"}}},
                     {"agentChanged", true}};
                 res.set_header("HX-Trigger",
                                trigger.dump(-1, ' ', true,
                                             nlohmann::ordered_json::error_handler_t::replace));
                 res.set_content("", "text/html; charset=utf-8");
             });

    // -- POST /api/dashboard/execute — HTMX-native instruction dispatch --------
    sink.Post("/api/dashboard/execute",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "Execution", "Execute")) return;
                 if (refuse_cross_site_write(req, res)) return;

                 auto instruction = extract_form_value(req.body, "instruction");

                 // CDX-P1-01: read the DECODED param first (httplib percent-decodes
                 // both keys and values when it parses an
                 // application/x-www-form-urlencoded body into req.params), falling
                 // back to the raw-body helper only for a non-form Content-Type
                 // httplib does not parse into req.params (UP-10). A raw-byte scan
                 // alone (the prior form of this line) cannot see a percent-encoded
                 // field NAME — e.g. `sc%6fpe=` decodes to `scope` in req.params but
                 // never matches the literal `scope=` needle `extract_form_value`
                 // scans for — so encoding the key name reopened exactly the
                 // supplied-vs-omitted collapse CDX-R8-01 closed. Mirrors
                 // echo-execute's identical fix below.
                 auto scope = req.get_param_value("scope");
                 if (scope.empty())
                     scope = extract_form_value(req.body, "scope");

                 if (instruction.empty()) {
                     res.set_content(
                         "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context is-error\">"
                         "No instruction entered.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // E-1 (operate-extras 6.2): an OPTIONAL `scope_expression` targets the send
                 // at a scope expression. Decoded param first, raw body second, for the same
                 // percent-encoded-field-name reason as `scope` above. Absent = no change.
                 std::string target_expression;
                 const bool expression_supplied =
                     req.has_param("scope_expression") ||
                     form_value_supplied(req.body, "scope_expression");
                 if (expression_supplied) {
                     target_expression = req.get_param_value("scope_expression");
                     if (target_expression.empty())
                         target_expression = extract_form_value(req.body, "scope_expression");
                     // A refusal is a 400 (htmx surfaces it through htmx:responseError) that
                     // names its reason and writes one denied audit row. Nothing dispatches.
                     auto refuse_expression = [&](const char* reason, const std::string& text) {
                         audit_or_flag(req, res, "command.dispatch", "denied", "command", "",
                                       std::string("reason=") + reason);
                         res.status = 400;
                         res.set_content(
                             "<span id=\"result-context\" hx-swap-oob=\"true\""
                             " class=\"result-context is-error\" data-reason=\"" +
                                 std::string(reason) + "\">" + html_escape(text) + "</span>",
                             "text/html; charset=utf-8");
                     };
                     if (req.has_param("scope") || form_value_supplied(req.body, "scope")) {
                         // Never pick one silently. The Console's hidden scope=__all__ is why
                         // the page disables and omits it when the expression is chosen (S8).
                         refuse_expression("target_conflict",
                                           "Choose either a picked target or a scope "
                                           "expression, not both.");
                         return;
                     }
                     if (target_expression.empty()) {
                         // CDX-R8-01 class: a supplied-but-empty value is never the fleet.
                         refuse_expression("scope_expression_empty",
                                           "The scope expression is empty. Nothing was sent.");
                         return;
                     }
                     if (target_expression.size() > yuzu::server::mcp::kExecInstrScopeMaxLen) {
                         refuse_expression("scope_expression_too_long",
                                           "The scope expression is too long. Nothing was sent.");
                         return;
                     }
                     auto parsed = yuzu::scope::parse(target_expression);
                     if (!parsed) {
                         refuse_expression("scope_expression_invalid",
                                           "The scope expression is not valid, so nothing was "
                                           "sent: " + parsed.error());
                         return;
                     }
                     // G1/S4: the resolver answers "" for an unknown attribute and `!=`/NOT
                     // invert that into "everyone", so a typo would fan out fleet-wide.
                     std::vector<std::string> kinds;
                     for (const auto& k : yuzu::server::detail::scope_kind_catalog())
                         kinds.push_back(k.kind);
                     if (auto bad = yuzu::server::first_unknown_scope_attribute(*parsed, kinds)) {
                         refuse_expression("scope_unknown_attribute",
                                           "Unknown attribute '" + *bad +
                                               "'. Nothing was sent. Check the spelling "
                                               "against Scope kinds.");
                         return;
                     }
                 }

                 // Parse CLI-style key=value parameters from instruction text
                 auto [command_text, inline_params] = parse_instruction_params(instruction);

                 // Handle built-in "help" command — render directly
                 auto lower_cmd = command_text;
                 for (auto& c : lower_cmd) c = static_cast<char>(std::tolower(c));
                 if (lower_cmd == "help" || lower_cmd.starts_with("help ")) {
                     std::string filter;
                     if (lower_cmd.size() > 5)
                         filter = lower_cmd.substr(5);

                     // Get help content — contains <tr> rows then OOB elements.
                     // Extract only the <tr> rows (everything up to the first
                     // <span or <thead OOB tag) for the tbody swap.
                     auto full = registry_->help_html(filter);
                     auto oob_start = full.find("<span ");
                     std::string rows_only = (oob_start != std::string::npos)
                                                 ? full.substr(0, oob_start)
                                                 : full;
                     // Count rows (each data row is a <tr class="result-row">)
                     int row_count = 0;
                     for (size_t p = 0; (p = rows_only.find("result-row", p)) != std::string::npos; ++p)
                         ++row_count;

                     std::string context = filter.empty() ? "help \u2014 all plugins"
                                                           : "help " + html_escape(filter);

                     // Build OOB response — each element is a standalone OOB swap
                     std::string html;
                     html += "<thead id=\"results-thead\" hx-swap-oob=\"innerHTML\">"
                             "<tr><th class=\"col-agent\">Plugin</th>"
                             "<th>Action</th><th>Description</th></tr></thead>";
                     html += "<tbody id=\"results-tbody\" hx-swap-oob=\"innerHTML\">"
                             + rows_only + "</tbody>";
                     html += "<span id=\"result-context\" hx-swap-oob=\"true\""
                             " class=\"result-context\">"
                             + html_escape(context) + "</span>";
                     html += "<strong id=\"row-count\" hx-swap-oob=\"true\">"
                             + std::to_string(row_count) + "</strong>";
                     // Clear filter bar and pagination for help display. outerHTML ("true"), not
                     // innerHTML, for the filter bar, the pager and the chart-deck host below:
                     // replacing the element removes the previous command's hx-get / hx-trigger
                     // (its pending 2 s load would otherwise land that command's chrome over the
                     // help table) and, for the pager, clears the view stamp the SSE summary
                     // refresh reads (an innerHTML clear would leave the old data-page on it).
                     html += "<div id=\"filter-bar\" hx-swap-oob=\"true\"></div>";
                     html += "<nav id=\"result-pagination\" hx-swap-oob=\"true\"></nav>";
                     html += "<div id=\"result-summary\" hx-swap-oob=\"innerHTML\"></div>";
                     html += "<div id=\"group-form-slot\" hx-swap-oob=\"innerHTML\"></div>";
                     // Clear any chart deck from a prior query — help is
                     // a no-chart command so any lingering deck would
                     // overlay the help table. The htmx:beforeRequest
                     // listener on #instr-form clears it client-side too;
                     // this OOB swap is defence-in-depth so a future
                     // refactor of that listener can't silently leave
                     // stale charts on the page.
                     html += "<div id=\"chart-deck-host\" hx-swap-oob=\"true\"></div>";
                     // The help table replaces the results: abort a results request still in
                     // flight for the previous command (see kResultsAbortTrigger).
                     res.set_header("HX-Trigger",
                                    "{" + std::string{kResultsAbortTrigger} + "}");
                     res.set_content(html, "text/html; charset=utf-8");
                     return;
                 }

                 // Resolve instruction text → plugin/action
                 auto [plugin, action] = resolve_fn_(lower_cmd);
                 if (plugin.empty()) {
                     // Defensive: clear any chart deck from a prior
                     // query so the unknown-command banner isn't
                     // overlaid on a stale chart.
                     res.set_content(
                         "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context is-error\">"
                         "Unknown command: &quot;" + html_escape(instruction) +
                         "&quot;. Type &quot;help&quot; to list all commands.</span>"
                         "<div id=\"chart-deck-host\" hx-swap-oob=\"innerHTML\"></div>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // Issue #587: reverse-lookup an InstructionDefinition that
                 // matches (plugin, action) AND either has a
                 // spec.visualization OR a non-empty result_schema. When
                 // found, propagate the definition_id through the
                 // result-render flow so the chart deck renders inline
                 // (visualization match) and/or render_results resolves
                 // per-action columns via resolve_render_columns
                 // (result_schema match, PR1.7 remediation) instead of
                 // falling back to columns_for_plugin's fixed per-plugin
                 // schema — the fix for actions like registry's
                 // list_profiles, whose column shape columns_for_plugin
                 // does not know at all. A result_schema-only match still
                 // resolves an empty chart deck (VisualizationEngine::count
                 // is 0 without a visualization_spec), so this is a no-op
                 // for every definition that doesn't also declare charts.
                 //
                 // Closes governance CP-1 / sec-F1 / ER-NEW-2: gate the
                 // reverse-lookup on `InstructionDefinition:Read` so a
                 // principal with `Execution:Execute` but denied
                 // `InstructionDefinition:Read` cannot enumerate definition
                 // IDs via this side channel. The dispatch itself is
                 // already authorised — we only suppress the chart-deck
                 // enrichment, not the command. perm_fn_'s deny path
                 // writes 403 to its res argument, so we hand it a
                 // throwaway Response and discard the side effect.
                 std::string def_id;
                 httplib::Response def_perm_res;
                 bool can_read_defs = perm_fn_(req, def_perm_res,
                                               "InstructionDefinition", "Read");
                 if (can_read_defs && instruction_store_ &&
                     instruction_store_->is_open()) {
                     InstructionQuery q;
                     q.plugin_filter = plugin;
                     q.enabled_only = true;
                     q.limit = 50;
                     // ADR-0058: a DB-error result leaves def_id empty (enrichment
                     // skipped below), same as an empty result did pre-migration.
                     auto defs_result = instruction_store_->query_definitions(q);
                     if (defs_result) {
                         for (const auto& d : *defs_result) {
                             if (d.action != action) continue;
                             if (!VisualizationEngine::has_visualization(d.visualization_spec) &&
                                 d.result_schema.empty())
                                 continue;
                             def_id = d.id;
                             break;
                         }
                     }
                 }

                 // Resolve scope → agent_ids or scope expression.
                 //
                 // CDX-R8-01: a SUPPLIED `scope=` that resolves to nothing is an
                 // ERROR, not a fleet broadcast — `extract_form_value` returns ""
                 // for an absent key and an empty one alike, so the two must be
                 // told apart HERE or they collapse into the same request
                 // (dispatch_target_shape.hpp:14-16). `__all__` is passed THROUGH
                 // as a named broadcast rather than stripped to empty+empty, so
                 // the fleet is reached by NAME, never inferred from emptiness.
                 std::vector<std::string> agent_ids;
                 std::string scope_expr;
                 if (expression_supplied) {
                     scope_expr = target_expression;
                 } else if (!scope.empty() && scope.starts_with("group:")) {
                     scope_expr = scope;
                 } else if (!scope.empty() && scope != yuzu::server::kBroadcastScope) {
                     agent_ids.push_back(scope);
                 } else if (scope == yuzu::server::kBroadcastScope) {
                     scope_expr = std::string(yuzu::server::kBroadcastScope);
                 } else if (req.has_param("scope") || form_value_supplied(req.body, "scope")) {
                     res.set_content(
                         "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context is-error\">"
                         "No target selected. Choose agents, or pick All agents "
                         "to reach the fleet.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }
                 // scope omitted entirely → the legacy UI contract: the whole fleet
                 // (still narrowed to the operator's visible set by the seam).

                 // Dispatch with inline CLI parameters. CDX-R7-02: narrow to the
                 // operator's Execution:Execute visible set via the shared
                 // dispatch_confined seam (same confinement as /api/command +
                 // MCP). An UNWIRED derivation fails CLOSED (present-empty set →
                 // reaches nobody), never nullopt/unfiltered.
                 yuzu::server::DispatchCaller caller =
                     caller_fn_ ? caller_fn_(req)
                               : yuzu::server::DispatchCaller{
                                     .exec_visible = yuzu::server::authz::deny_all()};

                 // ── PR6.0b: Destructive-class TARGETING gate ────────────────
                 // The exec console is the third operator-facing surface that
                 // resolves a free-form plugin.action and can fan it out
                 // (`scope=__all__`, `scope=group:<id>`, or `scope` omitted
                 // entirely — the legacy UI contract read a few lines above as
                 // "the whole fleet"). #3685 gated the other two, /api/command
                 // and MCP execute_instruction; this one reaches agents through
                 // ServerImpl::dispatch_confined instead and was left
                 // untargeted-fan-out-capable for every Destructive row that
                 // does not additionally carry ExecuteGate::AdminOrApproval —
                 // echo.purge_source, registry.delete_key, filesystem
                 // .delete_lines, tags.clear, storage.clear and the rest.
                 //
                 // SAME chokepoint, not a copy: evaluate_destructive_targeting
                 // and confine_destructive_targets come from
                 // dispatch_destructive_gate.hpp unchanged, and both refusal
                 // strings are that header's named constants, so this surface
                 // cannot drift from the other two. That header's own doc
                 // comment records why the gate belongs HERE, in route/handler
                 // code, and NOT in the shared dispatch_confined seam (D3: a
                 // scheduled Destructive fire legitimately targets by scope,
                 // and gating the seam would silently kill every one of them).
                 {
                     if (!classify_fn_) {
                         // FAIL-CLOSED, matching McpServer::ClassifyFn's
                         // contract. A silently-unwired classifier would revert
                         // this gate while every other test stayed green — the
                         // ContainmentGate{} class of regression. Production
                         // wires it unconditionally in server.cpp; reaching
                         // this branch on a live request means that regressed.
                         spdlog::error("dashboard execute: capability classifier unwired — "
                                       "refusing dispatch of {}:{} (Destructive targeting "
                                       "cannot be decided)",
                                       plugin, action);
                         audit_or_flag(req, res, "command.dispatch", "denied", "command", "",
                                       "reason=classifier_unavailable " +
                                           onbehalf::sanitize_for_log(plugin, 128) + ":" +
                                           onbehalf::sanitize_for_log(action, 128));
                         res.set_content(
                             "<span id=\"result-context\" hx-swap-oob=\"true\""
                             " class=\"result-context is-error\">"
                             "Command classification is unavailable. Cannot dispatch.</span>"
                             "<div id=\"chart-deck-host\" hx-swap-oob=\"innerHTML\"></div>",
                             "text/html; charset=utf-8");
                         return;
                     }
                     const auto gate = yuzu::server::evaluate_destructive_targeting(
                         classify_fn_(plugin, action),
                         /*valid_nonempty_agent_ids=*/!agent_ids.empty(),
                         // The handler has already collapsed the supplied-vs-
                         // omitted question above (CDX-R8-01) and turned a
                         // group:/__all__ selection into scope_expr, so this is
                         // the post-validation shape the header's caller
                         // contract requires — never a raw extraction result.
                         /*scope_key_present=*/!scope_expr.empty(),
                         /*agent_id_count=*/agent_ids.size());
                     // Exhaustive, no `default:` — the same switch shape
                     // /api/command and MCP's backstop use over this enum, and
                     // the reason ClassifyMiss is an enumerator rather than a
                     // skippable `if` branch.
                     switch (gate.verdict) {
                     case yuzu::server::DestructiveTargetingVerdict::NotDestructive:
                         // ReadOnly / Mutating: this gate does not apply and
                         // must not narrow anything. Dispatch proceeds byte-
                         // identically to pre-PR6.0b.
                         break;
                     case yuzu::server::DestructiveTargetingVerdict::ClassifyMiss:
                         // Policy B, same as /api/command and MCP's backstop:
                         // fall through to the shared dispatch chokepoint,
                         // which denies a real miss unconditionally with its
                         // own taxonomy, metric and audit shape. An early
                         // denial here would only duplicate — and risk
                         // drifting from — that evidence.
                         break;
                     case yuzu::server::DestructiveTargetingVerdict::RefuseUntargeted: {
                         // Counted on the SAME series as the /api/command and
                         // MCP refusals, with this surface's own `route` label
                         // — not a fourth metric for a third surface, and
                         // deliberately not the `yuzu_server_dispatch_denied
                         // _total` family, which means "classification or
                         // authorization refused this dispatch" and is owned by
                         // build_classified_command. Guarded like both existing
                         // sites: an increment failure must never skip the
                         // audit write or the response below it.
                         if (metrics_) {
                             try {
                                 metrics_
                                     ->counter("yuzu_server_dispatch_target_rejected_total",
                                               {{"route", "dashboard"},
                                                {"reason", std::string(gate.refusal_reason)}})
                                     .increment();
                             } catch (...) { // NOLINT(bugprone-empty-catch)
                             }
                         }
                         // scope_expr is operator-supplied and percent-decoded, so a
                         // %0a would inject a line break into the server log. The
                         // sibling /api/command refusal sanitises its logged fields
                         // for exactly this reason; match it rather than deviate.
                         // Wave 7 PR7.2: this arm now also covers a Forensics
                         // single-target refusal (reason=forensic_untargeted).
                         spdlog::warn("dashboard execute: refusing {}:{} — {} "
                                      "(scope='{}')",
                                      plugin, action, gate.refusal_reason,
                                      onbehalf::sanitize_for_log(scope_expr, 128));
                         // Audited under this surface's own command.dispatch
                         // verb, with the same `reason=` detail prefix
                         // /api/command's twin refusal writes.
                         audit_or_flag(req, res, "command.dispatch", "denied", "command", "",
                                       "reason=" + std::string(gate.refusal_reason) + " " +
                                           onbehalf::sanitize_for_log(plugin, 128) + ":" +
                                           onbehalf::sanitize_for_log(action, 128));
                         // In-surface denial shape: every other refusal in this
                         // handler is a 200 carrying an OOB result-context
                         // span, because the caller is htmx swapping fragments
                         // into a live page — a 4xx with a JSON envelope would
                         // leave the console silent. The chart-deck clear
                         // mirrors the unknown-command arm above.
                         res.set_content(
                             "<span id=\"result-context\" hx-swap-oob=\"true\""
                             " class=\"result-context is-error\">" +
                                 html_escape(std::string(gate.refusal_message)) +
                                 "</span>"
                                 "<div id=\"chart-deck-host\" hx-swap-oob=\"innerHTML\"></div>",
                             "text/html; charset=utf-8");
                         return;
                     }
                     case yuzu::server::DestructiveTargetingVerdict::Targeted: {
                         // Confine to the operator's visible agents, exactly as
                         // /api/command does. DestructiveVisibleAgents' nullopt
                         // means FAIL-CLOSED (deny-all) — the OPPOSITE of
                         // authz::VisibleSet's nullopt; the explicit
                         // constructor is what forces this call site to say so.
                         // An absent store or an ADR-0042-degraded read
                         // therefore empties the list rather than widening it.
                         std::optional<std::vector<std::string>> vis;
                         if (mgmt_group_store_)
                             vis = mgmt_group_store_->get_visible_agents(caller.principal);
                         // Kept for the refusal log below: confinement
                         // overwrites agent_ids, so the requested set is
                         // otherwise unrecoverable by the time we know it was
                         // emptied.
                         const std::vector<std::string> requested_ids = agent_ids;
                         agent_ids = yuzu::server::confine_destructive_targets(
                             agent_ids, yuzu::server::DestructiveVisibleAgents{std::move(vis)});
                         if (agent_ids.empty()) {
                             // /api/command answers 404 here; this surface
                             // answers in its own idiom for the reason given in
                             // the RefuseUntargeted arm. Audited as a scope
                             // violation, matching the sibling destructive
                             // fragment (echo retention-paused purge) — as of
                             // #2557's fix #5, /api/command now ALSO audits
                             // and counts this arm (it previously audited
                             // nothing here) — an operator dropped by
                             // confinement is exactly the event an incident
                             // review looks for.
                             // Log the requested target. Without this the
                             // agent an operator actually asked for is in
                             // NEITHER channel on this arm: the audit row
                             // carries an empty target_id, and the only other
                             // gate-arm log (the RefuseUntargeted warn above)
                             // records scope_expr, which is empty precisely
                             // when the caller named one explicit agent. An
                             // incident responder reconstructing the attempted
                             // blast radius of a refused Destructive dispatch
                             // would find nothing and could reasonably read the
                             // absence as log loss or tampering. Sanitised and
                             // capped because these ids ARE operator-supplied:
                             // `scope` comes straight off the request. (The
                             // sibling arms above log `plugin`/`action` raw and
                             // sanitise only `scope_expr` -- correct there,
                             // because those two are resolved against the
                             // registry's help_json and cannot carry request
                             // bytes. Do not read those as the convention for
                             // an operator-supplied value.)
                             std::string requested;
                             for (const auto& id : requested_ids) {
                                 if (!requested.empty()) requested += ",";
                                 requested += onbehalf::sanitize_for_log(id, 128);
                             }
                             spdlog::warn(
                                 "dashboard execute: destructive '{}:{}' refused -- none of the "
                                 "requested agents [{}] are in the caller's visible set",
                                 onbehalf::sanitize_for_log(plugin, 128),
                                 onbehalf::sanitize_for_log(action, 128), requested);
                             audit_or_flag(req, res, "command.dispatch", "denied", "command", "",
                                           "reason=scope_violation " +
                                               onbehalf::sanitize_for_log(plugin, 128) + ":" +
                                               onbehalf::sanitize_for_log(action, 128));
                             res.set_content(
                                 "<span id=\"result-context\" hx-swap-oob=\"true\""
                                 " class=\"result-context is-error\">" +
                                     html_escape(std::string(
                                         yuzu::server::kDestructiveNoVisibleAgentMessage)) +
                                     "</span>"
                                     "<div id=\"chart-deck-host\" hx-swap-oob=\"innerHTML\">"
                                     "</div>",
                                 "text/html; charset=utf-8");
                             return;
                         }
                         break;
                     }
                     }
                 }

                 // ADR-0033 section 9, "no audit row, no mutation": EVERY console send stores
                 // its `attempted` row BEFORE the dispatch (#3619; the expression-targeted send
                 // was the first), and a row that is not stored (or a sink that is not wired)
                 // refuses the send with a 503 and dispatches nothing. Every refusal above
                 // returned before this point, so a rejected request burns no `attempted` row.
                 // The outcome row ("success"/"failure") follows the dispatch. One correlation id
                 // (#7076) is the LAST token of the `attempted` detail and of every later
                 // `command.dispatch` row of this request, so an outcome pairs with its attempt;
                 // rows written before this point carry none.
                 const std::string cid = detail::make_correlation_id();
                 const std::string cid_token = " correlation_id=" + cid;
                 {
                     std::string attempted = plugin + ":" + action;
                     if (expression_supplied)
                         attempted += " scope_expression=" +
                                      onbehalf::sanitize_for_log(target_expression, 256);
                     else if (!agent_ids.empty())
                         attempted += " agents=" + std::to_string(agent_ids.size());
                     else if (!scope_expr.empty())
                         attempted += " scope=" + onbehalf::sanitize_for_log(scope_expr, 256);
                     else // no `scope` field at all: the fleet by omission
                         attempted += " scope=" + std::string(yuzu::server::kBroadcastScope);
                     attempted += cid_token;
                     if (!audit_attempted(
                             req, res, "command.dispatch", "command", "", attempted,
                             "<span id=\"result-context\" hx-swap-oob=\"true\""
                             " class=\"result-context is-error\""
                             " data-reason=\"audit_unavailable\">The audit record could not "
                             "be stored, so nothing was sent. Retry once the audit store "
                             "recovers.</span>"))
                         return;
                 }
                 // The Execution:Execute admission above ran before the wait too. With RBAC off
                 // the dispatch seam admits every human principal, so a JIT elevation that
                 // lapsed during the wait is caught only here (#3619 review). The gate writes
                 // its own refusal.
                 if (!perm_fn_(req, res, "Execution", "Execute")) {
                     audit_or_flag(req, res, "command.dispatch", "failure", "command", "",
                                   "reason=permission_revoked " +
                                       onbehalf::sanitize_for_log(plugin, 128) + ":" +
                                       onbehalf::sanitize_for_log(action, 128) + cid_token);
                     return;
                 }
                 // UP-5 (#3619): the attempted row can wait on the audit pool, so the caller's
                 // authority is resolved again here and the dispatch confines to what the
                 // caller may reach NOW; a revocation during the wait narrows the send. The
                 // gates above used the earlier resolution and only ever refuse.
                 if (caller_fn_) {
                     caller = caller_fn_(req);
                 } else {
                     caller = yuzu::server::DispatchCaller{};
                     caller.exec_visible = yuzu::server::authz::deny_all(); // unwired: fail CLOSED
                 }

                 auto dispatch_outcome =
                     dispatch_fn_(plugin, action, agent_ids, scope_expr, inline_params, caller);
                 auto& command_id = dispatch_outcome.command_id;
                 auto& sent = dispatch_outcome.sent;
                 // #7114: a chokepoint refusal is never "no agents connected". This console runs
                 // no pre-send dry run, so a non-admin Execution:Execute holder running an
                 // AdminOrApproval pair lands here every time, not only on a race. A permission
                 // refusal reads "Not permitted"; a secret refusal (ADR-3011: an unknown
                 // reference, a store that could not be read) says what it is (#9475). The token
                 // is a closed constexpr set, safe in markup.
                 if (dispatch_outcome.denied) {
                     const std::string token(detail::to_string(dispatch_outcome.denied->reason));
                     audit_or_flag(req, res, "command.dispatch", "failure", "command", command_id,
                                   "reason=dispatch_denied dispatch_reason=" + token + " " +
                                       onbehalf::sanitize_for_log(plugin, 128) + ":" +
                                       onbehalf::sanitize_for_log(action, 128) + cid_token);
                     res.set_content(denial_result_span(*dispatch_outcome.denied, plugin, action),
                                     "text/html; charset=utf-8");
                     return;
                 }
                 if (sent == 0) {
                     // Every send now has an `attempted` row (#3619), so every zero-reach send
                     // records its outcome, not only an expression-targeted one.
                     audit_or_flag(req, res, "command.dispatch", "failure", "command", command_id,
                                   (expression_supplied
                                        ? "reason=no_agents_reached scope_expression=" +
                                              onbehalf::sanitize_for_log(target_expression, 256)
                                        : std::string("reason=no_agents_reached")) +
                                       cid_token);
                     // #3424/#3511: don't blame connectivity for a fail-closed
                     // containment gate, a quarantine denial, or a withheld
                     // plugin-absent dispatch — same discrimination /api/command
                     // already surfaces, so the operator reading THIS console
                     // isn't pointed at the wrong remediation.
                     // An expression that matched nothing is not a connectivity fact: agents may
                     // be connected, none of them matched.
                     const char* message =
                         expression_supplied
                             ? "The expression matched no connected agent. Nothing was sent."
                             : "No agents connected. Cannot dispatch command.";
                     if (dispatch_outcome.scope_parse_error) {
                         // #3424/#3511 PR review fix round: this console
                         // accepts a scope expression (scope_expr, above)
                         // and reaches the same ConfinedDispatchOutcome
                         // scope_parse_error field mcp_server.cpp's
                         // execute_instruction reads -- checked first, same
                         // as there, since a malformed expression is a
                         // caller error, not a fleet-state fact.
                         message = "Invalid scope expression -- dispatch was not attempted. "
                                    "Fix the expression and resubmit; retrying unchanged will "
                                    "not help.";
                     } else if (dispatch_outcome.resolution_failed) {
                         // #2673: a failed read says nothing about who is connected.
                         message = "The target list could not be read, so nothing was sent; "
                                    "retry shortly.";
                     } else if (dispatch_outcome.containment_unreadable) {
                         message = "Containment state is unreadable — dispatch is failing "
                                    "closed and reaching no agent; check the quarantine store.";
                     } else if (dispatch_outcome.route_unreadable) {
                         // WS-4 4.2b Task D: the exact sibling of the
                         // containment branch above — a degraded gateway
                         // routing-directory read, not a per-target fact.
                         message = "The gateway routing directory could not be read for one "
                                    "or more targets — dispatch is failing closed rather than "
                                    "guessing where to route.";
                     } else if (dispatch_outcome.os_gate_unreadable) {
                         // #5294: presence unreadable while a per-OS kill
                         // switch is OFF -- transient, fails closed.
                         message = "Agent presence could not be read while a per-OS kill "
                                    "switch is set — dispatch is failing closed and reaching "
                                    "no agent; retry shortly.";
                     } else if (dispatch_outcome.denied_quarantined_count > 0) {
                         message = "Every target is quarantined — dispatch was withheld, "
                                    "not attempted.";
                     } else if (dispatch_outcome.unknown_plugin_count > 0) {
                         message = "The dispatched plugin is not in any target's reported "
                                    "inventory — dispatch was withheld, not attempted.";
                     } else if (dispatch_outcome.kill_switched_os_count > 0) {
                         // #5294
                         message = "Every target runs an OS for which this plugin action is "
                                    "switched off — dispatch was withheld, not attempted.";
                     } else if (dispatch_outcome.intended_count &&
                                *dispatch_outcome.intended_count == 0) {
                         // #2673
                         message = "No targets: nothing you can dispatch to matched. Only "
                                    "connected agents are considered.";
                     }
                     res.set_content(
                         "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context is-error\">" +
                             html_escape(message) + "</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // Success: return OOB swaps for the results area. Uses the
                 // same schema-aware resolution as render_results (PR1.7
                 // remediation) so a schema-only action's initial thead
                 // matches what the 2s-later chart-deck-host refresh
                 // renders, instead of flashing columns_for_plugin's
                 // fallback shape first.
                 auto col_names = resolve_render_columns(plugin, def_id);

                 std::string html;
                 html.reserve(4096);

                 // OOB: thead with column headers
                 html += "<thead id=\"results-thead\" hx-swap-oob=\"true\"><tr>";
                 for (size_t i = 0; i < col_names.size(); ++i) {
                     html += (i == 0) ? "<th class=\"col-agent\">" : "<th>";
                     html += html_escape(col_names[i]);
                     html += "</th>";
                 }
                 html += "</tr></thead>";

                 // tbody is cleared via the SSE command-status:RUNNING
                 // event (published by the DispatchFn before this POST
                 // response returns).  Clearing it here would race with
                 // SSE output events — fast agents respond before the
                 // browser receives this POST reply, so an innerHTML OOB
                 // here would wipe already-displayed result rows.

                 // Status badge and row count are set by the SSE
                 // command-status:RUNNING event (no OOB here — it
                 // would race with SSE updates from fast agents).

                 // OOB: result context (only set here, no SSE race)
                 html += "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context\">" +
                         html_escape(instruction) + " &rarr; " +
                         std::to_string(sent) + " agent" +
                         (sent != 1 ? "s" : "") + "</span>";

                 // OOB: filter bar — initially empty, self-refreshes after
                 // results arrive (facets are stored when agent responds,
                 // which is after this HTTP response returns).
                 // Issue #587: include definition_id when known so the
                 // re-fetched filter bar emits it as a hidden input and
                 // every subsequent /fragments/results call carries it,
                 // which keeps the chart deck rendered as filters change.
                 html += "<div id=\"filter-bar\" hx-swap-oob=\"true\""
                         " hx-get=\"/fragments/results/filter-bar?command_id=" +
                         url_query_value(command_id) + "&amp;plugin=" + url_query_value(plugin);
                 if (!def_id.empty())
                     html += "&amp;definition_id=" + url_query_value(def_id);
                 html += "\" hx-trigger=\"load delay:2s\" hx-swap=\"outerHTML\"></div>";

                 // OOB: chart deck — empty initially, self-refreshes once
                 // responses are in. Same delay window as the filter bar.
                 // Without this, the deck only appears after the operator
                 // touches a filter; users expect the chart to render as
                 // soon as the data arrives. `hx-swap-oob="true"` replaces
                 // the whole element (outerHTML) so the new hx-get /
                 // hx-trigger attributes attach; `innerHTML` would lose
                 // them.
                 // Emitted for every dispatch, with or without a definition: besides the chart deck
                 // this one load fills the summary and pager once the responses are in, so a
                 // plain action (no definition) is as honest as one with charts.
                 html += "<div id=\"chart-deck-host\" hx-swap-oob=\"true\""
                         " hx-get=\"/fragments/results?command_id=" +
                         url_query_value(command_id) + "&amp;plugin=" + url_query_value(plugin);
                 if (!def_id.empty())
                     html += "&amp;definition_id=" + url_query_value(def_id);
                 html += "\" hx-trigger=\"load delay:2s\" hx-swap=\"none\"></div>";

                 // OOB: clear pagination and summary
                 html += "<nav id=\"result-pagination\" hx-swap-oob=\"true\"></nav>";
                 html += "<div id=\"result-summary\" hx-swap-oob=\"true\"></div>";
                 html += "<div id=\"group-form-slot\" hx-swap-oob=\"true\"></div>";

                 // Toast via HX-Trigger, then abort any results request still in flight for the
                 // previous command. The abort key is LAST: htmx keeps a key's target for the keys
                 // after it, so an earlier target:#filter-bar would retarget the toast too (the
                 // in-flight xhr lives on the OLD #filter-bar, the sync element).
                 res.set_header("HX-Trigger",
                     "{\"showToast\":{\"message\":\"Command sent to " +
                     std::to_string(sent) +
                     " agent(s)\",\"level\":\"success\"}," +
                     std::string{kResultsAbortTrigger} + "}");
                 // The one marker that a send was dispatched. Every refusal above also answers
                 // 200 (the console swaps fragments and a 4xx body would be dropped), so the
                 // page cannot tell a send from a refusal by status: its History list adds a row
                 // only when this header is present.
                 res.set_header("X-Yuzu-Dispatched", std::to_string(sent));

                 // Closes governance CP-2 / C-16: append definition_id when
                 // the reverse-lookup resolved one, so SIEM correlation
                 // between command.dispatch and execution.visualization.fetch
                 // (2s later) is traceable by definition.
                 std::string detail =
                     plugin + ":" + action + " -> " + std::to_string(sent) + " agent(s)";
                 if (!def_id.empty())
                     detail += " definition_id=" + def_id;
                 if (expression_supplied)
                     detail += " scope_expression=" + onbehalf::sanitize_for_log(target_expression, 256);
                 detail += cid_token;
                 audit_or_flag(req, res, "command.dispatch", "success", "command", command_id,
                               detail);
                 res.set_header("X-Yuzu-Coverage-Key", auth::AuthManager::sha256_hex(command_id));

                 res.set_content(html, "text/html; charset=utf-8");
             });

    // -- POST /api/dashboard/echo-execute (Echo warehouse SQL query) -------------
    sink.Post("/api/dashboard/echo-execute",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "Execution", "Execute")) return;
                 if (refuse_cross_site_write(req, res)) return;

                 auto sql = req.get_param_value("sql");
                 if (sql.empty()) {
                     audit_or_flag(req, res, "echo.sql", "denied", "command", "",
                                   "reason=sql_missing");
                     res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                                     " class=\"result-context is-error\">"
                                     "Missing SQL query.</span>",
                                     "text/html; charset=utf-8");
                     return;
                 }

                 // M5: Server-side SQL validation with keyword blocklist (defense in depth)
                 if (sql.size() > 4096) {
                     audit_or_flag(req, res, "echo.sql", "denied", "command", "",
                                   std::format("reason=sql_too_large sql_bytes={}", sql.size()));
                     res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                                     " class=\"result-context is-error\">"
                                     "SQL query exceeds 4KB limit.</span>",
                                     "text/html; charset=utf-8");
                     return;
                 }
                 {
                     auto upper = sql;
                     for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                     size_t start = upper.find_first_not_of(" \t\r\n");
                     if (start == std::string::npos || !upper.substr(start).starts_with("SELECT")) {
                         audit_or_flag(req, res, "echo.sql", "denied", "command", "",
                                       "reason=not_select");
                         res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                                         " class=\"result-context is-error\">"
                                         "Only SELECT queries are allowed.</span>",
                                         "text/html; charset=utf-8");
                         return;
                     }
                     // Block dangerous keywords server-side too
                     static const char* blocked[] = {
                         "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE",
                         "ATTACH", "DETACH", "PRAGMA", "LOAD_EXTENSION", nullptr
                     };
                     for (auto kw = blocked; *kw; ++kw) {
                         if (upper.find(*kw) != std::string::npos) {
                             audit_or_flag(req, res, "echo.sql", "denied", "command", "",
                                           std::string("reason=forbidden_keyword keyword=") + *kw);
                             res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                                             " class=\"result-context is-error\">"
                                             "Query contains forbidden keyword.</span>",
                                             "text/html; charset=utf-8");
                             return;
                         }
                     }
                 }

                 // CDX-R8-01, the Echo sibling of the execute route above: tell a
                 // SUPPLIED-but-empty `scope=` apart from an omitted one, and pass
                 // `__all__` through by NAME instead of stripping it to empty+empty.
                 //
                 // UP-10: req.has_param()/get_param_value() only see the query
                 // string or a body httplib parsed into req.params — which happens
                 // ONLY for an `application/x-www-form-urlencoded` Content-Type. A
                 // non-form POST leaves a body-supplied `scope=` invisible to both,
                 // so the refusal below was silently skippable by sending any other
                 // Content-Type. Fall back to reading the raw body directly (the
                 // same form_value_supplied/extract_form_value the execute route
                 // above uses), which is Content-Type-independent.
                 auto scope = req.get_param_value("scope");
                 if (scope.empty())
                     scope = extract_form_value(req.body, "scope");
                 std::vector<std::string> agent_ids;
                 std::string scope_expr;
                 if (!scope.empty() && scope.starts_with("group:")) {
                     scope_expr = scope;
                 } else if (!scope.empty() && scope != yuzu::server::kBroadcastScope) {
                     agent_ids.push_back(scope);
                 } else if (scope == yuzu::server::kBroadcastScope) {
                     scope_expr = std::string(yuzu::server::kBroadcastScope);
                 } else if (req.has_param("scope") || form_value_supplied(req.body, "scope")) {
                     audit_or_flag(req, res, "echo.sql", "denied", "command", "",
                                   "reason=no_target");
                     res.set_content(
                         "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context is-error\">"
                         "No target selected. Choose agents, or pick All agents "
                         "to reach the fleet.</span>",
                         "text/html; charset=utf-8");
                     return;
                 }

                 // Preserve evidence of an attempted send even if the process exits
                 // before returning its receipt. Never log the SQL or its parameters.
                 if (!audit_attempted(req, res, "echo.sql", "command", "", "Echo SQL",
                                      "<span id=\"result-context\" hx-swap-oob=\"true\""
                                      " class=\"result-context is-error\" data-reason=\"audit_unavailable\">"
                                      "Could not save the audit record. No query was sent.</span>"))
                     return;
                 if (!perm_fn_(req, res, "Execution", "Execute")) {
                     audit_or_flag(req, res, "echo.sql", "failure", "command", "",
                                   "reason=permission_revoked");
                     return;
                 }

                 std::unordered_map<std::string, std::string> params;
                 params["sql"] = sql;
                 // CDX-R7-02: same confinement as /api/dashboard/execute — narrow
                 // to the operator's visible set, fail CLOSED if unwired.
                 yuzu::server::DispatchCaller caller =
                     caller_fn_ ? caller_fn_(req)
                               : yuzu::server::DispatchCaller{
                                     .exec_visible = yuzu::server::authz::deny_all()};
                 auto dispatch_outcome =
                     dispatch_fn_("echo", "sql", agent_ids, scope_expr, params, caller);
                 auto& command_id = dispatch_outcome.command_id;
                 auto& sent = dispatch_outcome.sent;

                 // #7114: a chokepoint refusal is a permission-class fact, never "No agents
                 // connected". echo.sql classifies Infrastructure:Read while this route gates on
                 // Execution:Execute, so a holder of only the second is refused on EVERY call.
                 if (dispatch_outcome.denied) {
                     const std::string token(detail::to_string(dispatch_outcome.denied->reason));
                     audit_or_flag(req, res, "echo.sql", "failure", "command", command_id,
                                   "reason=dispatch_denied dispatch_reason=" + token);
                     res.set_content(not_permitted_result_span(token), "text/html; charset=utf-8");
                     return;
                 }

                 if (sent == 0) {
                     audit_or_flag(req, res, "echo.sql", "failure", "command", command_id,
                                   "reason=no_agents_reached");
                     res.set_content("<span id=\"result-context\" hx-swap-oob=\"true\""
                                     " class=\"result-context is-error\">"
                                     "No agents connected.</span>",
                                     "text/html; charset=utf-8");
                     return;
                 }

                 // Success: return OOB swaps for the results area
                 std::string html;
                 // Dispatch already reset the live table via SSE. A late POST reply must
                 // preserve output and coverage that arrived while this request was pending.
                 html += "<span id=\"result-context\" hx-swap-oob=\"true\""
                         " class=\"result-context\">Echo SQL &rarr; " +
                         std::to_string(sent) + " agent" +
                         (sent != 1 ? "s" : "") + "</span>";
                 html += "<nav id=\"result-pagination\" hx-swap-oob=\"true\"></nav>";
                 html += "<div id=\"result-summary\" hx-swap-oob=\"true\"></div>";

                 res.set_header("HX-Trigger",
                     "{\"showToast\":{\"message\":\"Echo query sent to " +
                     std::to_string(sent) +
                     " agent(s)\",\"level\":\"success\"}}");

                 audit_or_flag(req, res, "echo.sql", "success", "command", command_id,
                               "Echo SQL -> " + std::to_string(sent) + " agent(s)");
                 res.set_header("X-Yuzu-Coverage-Key", auth::AuthManager::sha256_hex(command_id));

                 res.set_content(html, "text/html; charset=utf-8");
             });

    // -- GET /fragments/scope-list (enhanced with groups) ----------------------
    sink.Get("/fragments/scope-list",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (!perm_fn_(req, res, "Infrastructure", "Read")) return;
                auto session = auth_fn_(req, res);
                if (!session) return;

                std::string selected = req.get_param_value("selected");
                if (selected.empty()) selected = "__all__";

                auto html = render_scope_list(selected, session->username);
                res.set_content(html, "text/html; charset=utf-8");
            });

    // -- Echo retention-paused source list (Phase 15.A — issue #547) -----------
    //
    // GET renders the table for the calling operator from THEIR most-recent
    // echo.status scan (per-username state); POST dispatches a fresh scan
    // **scoped to the operator's visible agents** and records the new
    // command_id under the username key. Both routes filter rendered
    // responses by the operator's visible agent set so an operator without
    // visibility on a device cannot see its Echo config even via cached
    // scan results.
    //
    // Permission tiers (after Gate 2 hardening):
    //   GET  scan list      → Infrastructure:Read   (read-only render)
    //   POST scan dispatch  → Execution:Execute     (dispatches commands)
    //   POST reenable       → Execution:Execute     (mutates agent state)
    //
    // The two routes are deliberately separate (rather than one auto-fetch
    // route) so an operator viewing the page does not silently re-scan the
    // fleet on every page load — the dispatch is an explicit operator action,
    // surfaced in the audit trail.

    sink.Get("/fragments/echo/retention-paused",
            [this](const httplib::Request& req, httplib::Response& res) {
                // #2540: gated by the fleet read chokepoint (admit-then-filter), the same seam
                // as the REST twin below, not by the global perm_fn_ plus internal filtering:
                // a management-group-scoped Infrastructure:Read holder is admitted and sees
                // only the rows in gate.scope. Unwired fails closed (503).
                auto session = auth_fn_(req, res);
                if (!session) return;
                if (!session->token_scope_service.empty()) {
                    // Parity with the REST twin: the global gate this replaced denied EVERY
                    // service-scoped token outright (kServiceScopeGlobalSafe default-deny); the
                    // fleet gate would admit a confined one, so the denial is kept explicitly.
                    res.status = 403;
                    res.set_content("<span class=\"echo-row-error\">Permission denied.</span>",
                                    "text/html; charset=utf-8");
                    audit_or_flag(req, res, "echo.retention_paused.view", "denied",
                                  "Infrastructure", "",
                                  "service-scoped token denied fleet-wide retention scan read");
                    if (metrics_) {
                        metrics_->counter("yuzu_echo_dashboard_view_total",
                                          {{"frame", "retention"},
                                           {"result", "denied"}}).increment();
                    }
                    return;
                }
                if (!fleet_read_fn_) {
                    spdlog::error("echo.retention_paused fragment: fleet_read_fn_ unwired -- "
                                  "misconfigured call site; failing closed");
                    res.status = 503;
                    res.set_content("<span class=\"echo-row-error\">Service unavailable.</span>",
                                    "text/html; charset=utf-8");
                    if (metrics_) {
                        metrics_->counter("yuzu_echo_dashboard_view_total",
                                          {{"frame", "retention"},
                                           {"result", "denied"}}).increment();
                    }
                    return;
                }
                auto gate = fleet_read_fn_(req, res, "Infrastructure", "Read");
                if (!gate.admitted) {
                    if (metrics_) {
                        metrics_->counter("yuzu_echo_dashboard_view_total",
                                          {{"frame", "retention"},
                                           {"result", "denied"}}).increment();
                    }
                    return; // gate already wrote the refusal
                }
                // Per-operator scoped data — must not be cached by any
                // shared upstream proxy. UP-11 from Gate 4 unhappy-path:
                // a corporate proxy honoring default text/html caching
                // would re-replay one operator's filtered, visibility-
                // scoped table to a different operator on a shared
                // session-less URL.
                res.set_header("Cache-Control", "no-store, private");
                res.set_header("Vary", "Cookie");
                // Probe effective permissions WITHOUT mutating the real response
                // (perm_fn_ writes a 403 into whatever Response it's handed on
                // denial — feed it a throwaway, as probe_echo_scoped_perm does for the
                // scoped gate). Gates which row actions render: Re-enable needs
                // Execution:Execute, Purge needs the higher Infrastructure:Delete.
                // These stay GLOBAL probes (#2540 decision): a management-group-scoped
                // operator sees their in-scope rows without buttons and acts through the REST
                // twin. A per-row scoped probe would write an audit denial per refused probe
                // (require_scoped_permission), up to two rows per visible agent per page load.
                httplib::Response perm_probe;
                bool can_execute = perm_fn_(req, perm_probe, "Execution", "Execute");
                bool can_delete = perm_fn_(req, perm_probe, "Infrastructure", "Delete");
                res.set_content(
                    render_echo_retention_paused(session->username, can_execute, can_delete,
                                                 gate.scope, /*scope_is_authoritative=*/true),
                    "text/html; charset=utf-8");
                if (metrics_) {
                    metrics_->counter("yuzu_echo_dashboard_view_total",
                                      {{"frame", "retention"},
                                       {"result", "success"}}).increment();
                }
            });

    // -- REST v1 twin: same per-operator scan/paused-source list, JSON (#4027).
    // Per-operator-scoped Cache-Control posture as the fragment above;
    // unaudited on the success path — scan/config metadata, not per-device
    // behavioral content (matches this fragment's own today-unaudited posture; see
    // docs/api-twin-recipe.md's list_software_deployments worked example for the
    // same "metadata, not behavioral PII" reasoning).
    //
    // #4027 fix round (CDX-P1-01/K4): gate migrated from bare perm_fn_
    // (require_permission — a GLOBAL grant check that 403s a management-group
    // -scoped Infrastructure:Read holder before gather_echo_retention_paused
    // ever runs) to fleet_read_fn_ (require_fleet_read, the ADR-0017
    // admit-then-filter chokepoint) — same seam this class already wires for
    // /fragments/results above. The explicit service-scoped-token 403 BELOW is
    // deliberately kept even though fleet_read_fn_ would otherwise admit a
    // correctly-confined service-scoped caller here: this route previously
    // denied EVERY service-scoped token outright (perm_fn_'s empty
    // kServiceScopeGlobalSafe default-deny), matching this tool's own
    // list_echo_retention_paused MCP twin (C8 ServiceScopeClass::denied) and the
    // two REST device-picker twins (deny_fleet_wide_device_enumeration) — this
    // fix round repairs the management-group-scope gap, not a decision to
    // widen service-token access on this one surface while its twins stay
    // denied.
    sink.Get("/api/v1/echo/retention-paused",
            [this](const httplib::Request& req, httplib::Response& res) {
                const auto cid = detail::make_correlation_id();
                res.set_header("X-Correlation-Id", cid);
                auto session = auth_fn_(req, res);
                if (!session) return; // auth_fn_ already wrote the A4 401 body
                if (!session->token_scope_service.empty()) {
                    // #4027 fix round 2 (adversarial review CDX-P2-08): the
                    // gate this replaced (perm_fn_/require_permission) audited
                    // this exact denial via AuthRoutes::audit_log (its
                    // service-scope default-deny branch, auth_routes.cpp). This
                    // explicit check must not silently drop that durable
                    // evidence row — a metric alone carries no principal/request
                    // detail and cannot serve as audit evidence.
                    res.status = 403;
                    res.set_content(
                        detail::a4_denial(
                            res, 403,
                            "service-scoped tokens may not read the fleet-wide retention scan"),
                        "application/json");
                    audit_or_flag(req, res, "echo.retention_paused.view", "denied",
                                  "Infrastructure", "",
                                  "service-scoped token denied fleet-wide retention scan read");
                    if (metrics_) {
                        metrics_->counter("yuzu_echo_dashboard_view_total",
                                          {{"frame", "retention_rest"},
                                           {"result", "denied"}}).increment();
                    }
                    return;
                }
                if (!fleet_read_fn_) {
                    spdlog::error("echo.retention_paused: fleet_read_fn_ unwired — "
                                  "misconfigured call site; failing closed; cid={}", cid);
                    res.status = 503;
                    res.set_content(detail::error_json_a4(503, "service unavailable", cid),
                                    "application/json");
                    return;
                }
                auto gate = fleet_read_fn_(req, res, "Infrastructure", "Read");
                if (!gate.admitted) {
                    if (metrics_) {
                        metrics_->counter("yuzu_echo_dashboard_view_total",
                                          {{"frame", "retention_rest"},
                                           {"result", "denied"}}).increment();
                    }
                    return; // gate already wrote the A4 error body + status
                }
                // Per-operator scoped data — see the fragment route's UP-11 comment.
                res.set_header("Cache-Control", "no-store, private");
                res.set_header("Vary", "Cookie");
                // #4143 review fix: gate.scope is authoritative here — see
                // gather_echo_retention_paused's doc comment.
                const EchoRetentionPausedScan scan = gather_echo_retention_paused(
                    session->username, gate.scope, /*extra_scope_is_authoritative=*/true);
                res.set_content(
                    std::string("{\"data\":") + echo_retention_paused_json(scan) +
                        ",\"meta\":{\"api_version\":\"v1\"}}",
                    "application/json");
                if (metrics_) {
                    metrics_->counter("yuzu_echo_dashboard_view_total",
                                      {{"frame", "retention_rest"},
                                       {"result", "success"}}).increment();
                }
            });

    sink.Post("/fragments/echo/retention-paused/scan",
             [this](const httplib::Request& req, httplib::Response& res) {
                 // Dispatching a command to the fleet is an Execute action,
                 // not a Read. Sibling dispatch handlers (`run-instruction`,
                 // `echo-execute`) all gate on Execution:Execute — match.
                 if (!perm_fn_(req, res, "Execution", "Execute")) {
                     // Compliance F1: emit a denied audit row so SIEM rules
                     // alerting on RBAC-rejection probing have a data source.
                     // Without this, the audit catalog overclaims coverage.
                     audit_or_flag(req, res, "echo.status.scan", "denied", "command",
                                   "", "rbac_denied");
                     if (metrics_) {
                         metrics_->counter("yuzu_echo_scan_dispatched_total",
                                           {{"result", "denied"}}).increment();
                     }
                     return;
                 }
                 auto session = auth_fn_(req, res);
                 if (!session) return;
                 if (!dispatch_fn_) {
                     res.status = 503;
                     res.set_content("<div class=\"empty-state\">Dispatch "
                                     "unavailable.</div>",
                                     "text/html; charset=utf-8");
                     return;
                 }

                 // sre CAP-1: per-operator 30-second scan cooldown to defend
                 // against an operator (or compromised session) clicking Scan
                 // in a tight loop and storming the fleet with echo.status
                 // RPCs. Uses the already-stored dispatched_at field; no new
                 // state needed.
                 constexpr int64_t kScanCooldownSec = 30;
                 {
                     std::lock_guard<std::mutex> lk(echo_scan_mu_);
                     auto it = echo_scans_by_user_.find(session->username);
                     if (it != echo_scans_by_user_.end()) {
                         auto since = now_epoch() - it->second.dispatched_at;
                         if (since < kScanCooldownSec) {
                             res.status = 429;
                             res.set_header("Retry-After",
                                 std::to_string(kScanCooldownSec - since));
                             res.set_content(std::format(
                                 "<div class=\"empty-state\">Please wait "
                                 "<strong>{}</strong> second{} before "
                                 "scanning again.</div>",
                                 kScanCooldownSec - since,
                                 (kScanCooldownSec - since) == 1 ? "" : "s"),
                                 "text/html; charset=utf-8");
                             audit_or_flag(req, res, "echo.status.scan", "denied",
                                           "command", "",
                                           std::format("rate_limited cooldown={}s",
                                                        kScanCooldownSec - since));
                             if (metrics_) {
                                 metrics_->counter(
                                     "yuzu_echo_scan_dispatched_total",
                                     {{"result", "rate_limited"}}).increment();
                             }
                             return;
                         }
                     }
                 }

                 // Scope dispatch to the operator's visible agents only —
                 // never fan out to devices the operator cannot see.
                 // Empty visible set = nobody to scan; return early.
                 // ADR-0042: get_visible_agents is degrade-distinguishable —
                 // nullopt (store degraded) is treated as an empty visible set
                 // (fail-closed: scan nobody rather than fan out un-scoped).
                 std::vector<std::string> agent_ids;
                 if (mgmt_group_store_) {
                     if (auto vis = mgmt_group_store_->get_visible_agents(session->username))
                         agent_ids = std::move(*vis);
                 }
                 if (agent_ids.empty()) {
                     res.set_content(
                         "<div class=\"empty-state\">You have no agents "
                         "in scope to scan. Check your management-group "
                         "role assignments.</div>",
                         "text/html; charset=utf-8");
                     if (metrics_) {
                         metrics_->counter("yuzu_echo_scan_dispatched_total",
                                           {{"result", "no_visible_agents"}}).increment();
                     }
                     return;
                 }

                 std::unordered_map<std::string, std::string> params;
                 // CDX-R7-02: this Echo scan already narrows `agent_ids` by
                 // management-group (username) visibility above; ALSO narrow to
                 // the caller's Execution:Execute visible set via the shared
                 // dispatch_confined seam, so a service-scoped token cannot scan
                 // an out-of-service device its username visibility would admit.
                 // Fail CLOSED (present-empty) if the derivation is unwired.
                 yuzu::server::DispatchCaller caller =
                     caller_fn_ ? caller_fn_(req)
                               : yuzu::server::DispatchCaller{
                                     .exec_visible = yuzu::server::authz::deny_all()};
                 auto dispatch_outcome = dispatch_fn_(
                     "echo", "status", agent_ids, /*scope_expr=*/"", params, caller);
                 auto& command_id = dispatch_outcome.command_id;
                 auto& sent = dispatch_outcome.sent;

                 // #7114: a chokepoint refusal is a permission-class fact, never "none of the agents
                 // in your scope are connected". echo.status classifies Infrastructure:Read while
                 // this route gates on Execution:Execute, so a holder of only the second is refused
                 // on EVERY scan. Reported BEFORE the scan state is stored and the success row is
                 // written: nothing was dispatched, so there is nothing for the page to poll.
                 if (dispatch_outcome.denied) {
                     const std::string token(detail::to_string(dispatch_outcome.denied->reason));
                     audit_or_flag(req, res, "echo.status.scan", "failure", "command", command_id,
                                   "reason=dispatch_denied dispatch_reason=" + token);
                     res.set_header("HX-Trigger",
                                    refusal_toast_header(("Not permitted: " + token).c_str()));
                     res.set_header("Cache-Control", "no-store, private");
                     res.set_header("Vary", "Cookie");
                     res.set_content("<div class=\"empty-state\" data-reason=\"" + token +
                                         "\">Not permitted: " + token +
                                         ". The dispatch chokepoint refused this scan for you; "
                                         "nothing was dispatched.</div>",
                                     "text/html; charset=utf-8");
                     if (metrics_) {
                         metrics_->counter("yuzu_echo_scan_dispatched_total", {{"result", token}})
                             .increment();
                     }
                     return;
                 }

                 {
                     std::lock_guard<std::mutex> lk(echo_scan_mu_);
                     // Bounded LRU: drop the oldest entry by dispatched_at if
                     // we'd exceed the cap. Keeps memory bounded across
                     // operator turnover without per-request fairness games.
                     if (echo_scans_by_user_.size() >= kEchoScanStateCap &&
                         !echo_scans_by_user_.contains(session->username)) {
                         auto oldest = echo_scans_by_user_.begin();
                         for (auto it = echo_scans_by_user_.begin();
                              it != echo_scans_by_user_.end(); ++it) {
                             if (it->second.dispatched_at <
                                 oldest->second.dispatched_at) {
                                 oldest = it;
                             }
                         }
                         echo_scans_by_user_.erase(oldest);
                     }
                     auto& st = echo_scans_by_user_[session->username];
                     st.command_id = command_id;
                     st.dispatched_count = sent;
                     st.dispatched_at = now_epoch();
                 }

                 audit_or_flag(req, res, "echo.status.scan", "success", "command",
                               command_id,
                               std::format("dispatched to {} agent(s) in scope",
                                            sent));

                 std::string body;
                 if (sent == 0) {
                     body = "<div class=\"empty-state\">None of the agents "
                            "in your scope are currently connected. Bring "
                            "an agent online and click "
                            "<strong>Scan fleet</strong> again.</div>";
                     // Suppress the success-level toast on zero-reach — Gate 4
                     // happy-NICE-1 flagged "dispatched to 0 agent(s)" as
                     // misleading. Use a warning toast that matches the body.
                     res.set_header("HX-Trigger",
                         "{\"showToast\":{\"message\":\"No connected agents "
                         "in scope to scan\",\"level\":\"warning\"}}");
                     if (metrics_) {
                         metrics_->counter("yuzu_echo_scan_dispatched_total",
                                           {{"result", "no_connected_agents"}}).increment();
                     }
                 } else {
                     body = std::format(
                         "<div class=\"empty-state\">Scanning <strong>{}"
                         "</strong> agent{} (command <code>{}</code>) — "
                         "click <strong>Refresh</strong> in a moment to see "
                         "the results.</div>",
                         sent, sent == 1 ? "" : "s",
                         html_escape(std::string{command_id}));
                     res.set_header("HX-Trigger", std::format(
                         "{{\"showToast\":{{\"message\":\"Echo scan dispatched "
                         "to {} agent(s)\",\"level\":\"success\"}}}}", sent));
                     if (metrics_) {
                         metrics_->counter("yuzu_echo_scan_dispatched_total",
                                           {{"result", "success"}}).increment();
                     }
                 }
                 // Cache-Control: no-store applies to all fragment responses
                 // — fragment data is per-operator (post-hardening-round-1)
                 // and a shared upstream proxy that caches text/html could
                 // re-replay one operator's filtered scan result to a
                 // different operator (UP-11). Vary on Cookie so any
                 // proxy-cache that does honor CC still keys per-session.
                 res.set_header("Cache-Control", "no-store, private");
                 res.set_header("Vary", "Cookie");
                 res.set_content(body, "text/html; charset=utf-8");
             });

    // POST /fragments/echo/retention-paused/reenable
    //   form params: device_id, source
    //
    // Dispatches `echo.configure` with `<source>_enabled=true` to the single
    // named device. Per-source independence (the #539 invariant) means this
    // does not touch the other three sources on the device.
    //
    // Permission: Execution:Execute (dispatches a configure command — same
    // tier as run-instruction and echo-sql siblings; Gate 2 governance flagged
    // the original Infrastructure:Update as a tier mismatch).
    //
    // RBAC scope (#2540): the per-device scoped-permission chokepoint
    // (`scoped_perm_fn_`, Execution:Execute on device_id) is the sole gate and is
    // asked again after the `attempted` audit row. It answers with its own refusal
    // class and the route admits only on `Admitted`: a denial is rejected with the
    // same 404 body as not-connected so non-operators cannot use this endpoint as
    // an existence-enumeration oracle, while an authorization that could not be
    // evaluated (an unwired gate, a gate that answered 503, a degraded RBAC or
    // management-group read) answers 503 with an error toast and is audited and
    // counted as such. A service-scoped token is refused 403 before any of it.
    //
    // Repeat bound: one dispatch per (device, source) per 30 s, held from the gate's
    // admission to the end of the request (`echo_action_cooldown_`); a repeat answers
    // 429 and writes no `attempted` row. The `attempted` row carries a correlation id
    // as its last token and so does every row written after it (`cid=`).
    sink.Post("/fragments/echo/retention-paused/reenable",
             [this](const httplib::Request& req, httplib::Response& res) {
                 constexpr std::string_view kFamily = echo_source::kReenableTotal;
                 constexpr std::string_view kSurface = echo_source::kSurfaceDashboard;
                 auto session = auth_fn_(req, res);
                 if (!session) return;
                 if (!session->token_scope_service.empty()) {
                     // #2540: the global gate this route asked before refused EVERY
                     // service-scoped token (kServiceScopeGlobalSafe default-deny); the scoped
                     // gate's service branch would admit a confined one, and Re-enable has no
                     // REST route, so the refusal is kept explicitly (as on the GET frame). It
                     // does not depend on device_id, so it is not an existence oracle.
                     res.status = 403;
                     res.set_content("<span class=\"echo-row-error\">Permission denied.</span>",
                                     "text/html; charset=utf-8");
                     audit_or_flag(req, res, "echo.source.reenable", "denied", "command", "",
                                   "service_scoped_token_denied");
                     echo_source::count(metrics_, kFamily, kSurface, "denied");
                     return;
                 }
                 // CSRF same-site gate (parity with the purge fragment; defense-in-depth
                 // on top of SameSite=Lax). Reject cross-origin/header-less cookie POSTs.
                 {
                     const std::string origin = req.get_header_value("Origin");
                     const std::string referer = req.get_header_value("Referer");
                     const bool same_site =
                         !(origin.empty() && referer.empty()) &&
                         origin_is_same_site(req.get_header_value("Host"), origin, referer,
                                             csrf_trusted_origins_);
                     if (!same_site) {
                         audit_or_flag(req, res, "echo.source.reenable", "denied", "command", "",
                                       "csrf_cross_origin");
                         echo_source::count(metrics_, kFamily, kSurface, "denied");
                         res.status = 403;
                         res.set_content(
                             "<span class=\"echo-row-error\">Cross-origin request refused.</span>",
                             "text/html; charset=utf-8");
                         return;
                     }
                 }
                 if (!dispatch_fn_) {
                     res.status = 503;
                     res.set_content("<span class=\"echo-row-error\">Dispatch "
                                     "unavailable.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "infra_unavailable");
                     return;
                 }

                 auto device_id = req.has_param("device_id")
                     ? req.get_param_value("device_id")
                     : extract_form_value(req.body, "device_id");
                 auto source = req.has_param("source")
                     ? req.get_param_value("source")
                     : extract_form_value(req.body, "source");

                 if (device_id.empty() || source.empty()) {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">"
                                     "device_id and source are required."
                                     "</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }
                 // #7811: the posted id reaches the scoped gate's denial row and the
                 // `attempted` row detail, and the audit store keeps CR, LF and TAB, so an
                 // over-long or control-byte id is refused before the gate; no audit row.
                 if (!auth::agent_id_is_audit_safe(device_id)) {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">Invalid device id.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }
                 // Validate source against the canonical four. Anything else
                 // would be a forged form submission; reject rather than
                 // dispatch a configure command with an arbitrary key.
                 if (source != "process" && source != "tcp" &&
                     source != "service" && source != "user") {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">"
                                     "Unknown source — must be one of "
                                     "process, tcp, service, user.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }

                 // #2540: the per-device scoped-permission chokepoint
                 // (Execution:Execute on the posted device) is the SOLE
                 // authorization gate, as on the REST purge twin; it fails closed and
                 // reports its own refusal class. A gate that could not evaluate
                 // authority (unwired, answered 503, or a degraded authorization read)
                 // answers 503, never the 404; any other refusal collapses to the same
                 // 404 body as not-connected so the response cannot enumerate device
                 // existence. The audit detail records the real reason.
                 const auto gate = probe_echo_scoped_perm(scoped_perm_fn_, req, "Execution",
                                                          "Execute", device_id);
                 if (gate != ScopedGateOutcome::Admitted) {
                     audit_or_flag(req, res, "echo.source.reenable",
                                   std::string(echo_source::admission_audit_result(gate)),
                                   "command", "",
                                   std::format("{} source={}",
                                               echo_source::refusal_detail(gate, false), source));
                     write_echo_scoped_refusal(res, gate);
                     echo_source::count(metrics_, kFamily, kSurface,
                                        echo_source::refusal_result(gate, false));
                     return;
                 }

                 // One dispatch per (device, source) per 30 s. The key is held from here to the
                 // end of the request, so a repeat that arrives while this one is still in flight
                 // is refused too; the Slot below ends the hold on every exit.
                 const std::string cooldown_key =
                     std::string("reenable\x1f") + device_id + "\x1f" + source;
                 if (const auto wait = echo_action_cooldown_.try_acquire(cooldown_key, now_epoch())) {
                     res.status = 429;
                     res.set_header("Retry-After", std::to_string(*wait));
                     res.set_header(
                         "HX-Trigger",
                         refusal_toast_header(
                             std::format("This source was just re-enabled. Wait {} second{} "
                                         "before trying again.",
                                         *wait, *wait == 1 ? "" : "s")
                                 .c_str()));
                     res.set_content("<span class=\"echo-row-error\">Please wait before "
                                     "repeating this action.</span>",
                                     "text/html; charset=utf-8");
                     audit_or_flag(req, res, "echo.source.reenable", "denied", "command", "",
                                   std::format("rate_limited cooldown={}s device={} source={}",
                                               *wait, audit_token(device_id), source));
                     echo_source::count(metrics_, kFamily, kSurface, "rate_limited");
                     return;
                 }
                 echo_source::EchoActionCooldown::Slot slot{echo_action_cooldown_, cooldown_key};

                 // One correlation id ties this attempted row to every row written after it
                 // (a later refusal, the dispatch outcome, the success): the last token of each.
                 const std::string cid = detail::make_correlation_id();

                 // ADR-0033 section 9, "no audit row, no mutation" (#3619): re-enabling
                 // capture changes the device's state, so the `attempted` row is stored before
                 // the dispatch; every refusal above returned first (none burns a row).
                 if (!audit_attempted(req, res, "echo.source.reenable", "command", "",
                                      std::format("device={} source={} cid={}",
                                                  audit_token(device_id), source, cid),
                                      std::string("<span class=\"echo-row-error\""
                                                  " data-reason=\"audit_unavailable\">") +
                                          kEchoAuditRefusal + "</span>",
                                      kEchoAuditRefusal)) {
                     // A counted exit like every other one here, under its own value: this
                     // is an audit outage, not an RBAC refusal (`denied`).
                     echo_source::count(metrics_, kFamily, kSurface, "audit_unavailable");
                     return;
                 }
                 // Execution:Execute on this device was admitted before the wait; decide it
                 // again so a grant withdrawn during the wait dispatches nothing (#3619 review).
                 // The gate writes its own refusal row; counted as the refusal it is.
                 if (const auto recheck = probe_echo_scoped_perm(scoped_perm_fn_, req, "Execution",
                                                                 "Execute", device_id);
                     recheck != ScopedGateOutcome::Admitted) {
                     // The `attempted` row exists, so this is its `failure` outcome whatever the
                     // class; the detail says whether the grant moved, the session ended, or the
                     // gate could not decide.
                     audit_or_flag(req, res, "echo.source.reenable", "failure", "command", "",
                                   std::format("{} device={} source={} cid={}",
                                               echo_source::refusal_detail(recheck, true),
                                               audit_token(device_id), source, cid));
                     write_echo_scoped_refusal(res, recheck);
                     echo_source::count(metrics_, kFamily, kSurface,
                                        echo_source::refusal_result(recheck, true));
                     return;
                 }

                 std::unordered_map<std::string, std::string> params;
                 params[std::format("{}_enabled", source)] = "true";
                 // CDX-R7-02: reaches a single visibility-gated device_id — ALSO
                 // narrow to the caller's Execution:Execute visible set (the Ids
                 // arm of dispatch_confined drops an out-of-scope device_id), so
                 // a service-scoped token cannot re-enable capture on a device
                 // outside its service. Fail CLOSED if the derivation is unwired.
                 yuzu::server::DispatchCaller caller =
                     caller_fn_ ? caller_fn_(req)
                               : yuzu::server::DispatchCaller{
                                     .exec_visible = yuzu::server::authz::deny_all()};
                 // From here a dispatch is under way: the key is committed on every exit unless
                 // the dispatch reached nobody (nothing_sent below).
                 slot.dispatching(now_epoch());
                 auto dispatch_outcome = dispatch_fn_(
                     "echo", "configure", {device_id}, /*scope_expr=*/"",
                     params, caller);
                 auto& command_id = dispatch_outcome.command_id;
                 auto& sent = dispatch_outcome.sent;

                 // #7114: a chokepoint refusal (e.g. approval_required) is reported as such, not as
                 // an unreachable agent.
                 if (dispatch_outcome.denied) {
                     slot.nothing_sent();
                     const std::string token =
                         respond_echo_dispatch_denied(res, *dispatch_outcome.denied, "configure");
                     audit_or_flag(req, res, "echo.source.reenable", "failure", "command", "",
                                   std::format("dispatch_denied reason={} device={} source={} cid={}",
                                               token, audit_token(device_id), source, cid));
                     echo_source::count(metrics_, kFamily, kSurface, token);
                     return;
                 }

                 if (sent == 0) {
                     slot.nothing_sent();
                     audit_or_flag(req, res, "echo.source.reenable", "failure",
                                   "command", "",
                                   std::format("agent_not_connected source={} cid={}", source,
                                               cid));
                     res.status = 404;
                     res.set_content(kEchoAgentNotReachableHtml, "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "agent_not_connected");
                     return;
                 }

                 audit_or_flag(req, res, "echo.source.reenable", "success",
                               "command", command_id,
                               std::format("device={} source={} cid={}", audit_token(device_id),
                                           source, cid));
                 echo_source::count(metrics_, kFamily, kSurface, "success");

                 res.set_header("HX-Trigger", std::format(
                     "{{\"showToast\":{{\"message\":\"Re-enabling {} on "
                     "{}\",\"level\":\"success\"}}}}",
                     source, html_escape(std::string{device_id})));
                 // No-store on every fragment response (UP-11 mitigation).
                 res.set_header("Cache-Control", "no-store, private");
                 res.set_header("Vary", "Cookie");
                 // Empty response body — combined with hx-swap=delete on
                 // the row, this drops the row optimistically. The next
                 // Refresh will reconcile against a fresh echo.status.
                 res.set_content("", "text/html; charset=utf-8");
             });

    // POST /fragments/echo/retention-paused/purge — Phase 15.A destructive purge.
    // Mirrors /reenable but (a) gates on Infrastructure:Delete (higher tier than
    // re-enable's Execution:Execute), (b) dispatches echo.purge_source, and (c)
    // leaves the source PAUSED (purge drops data without re-enabling collection).
    // The agent refuses if the source is still enabled — that is the authoritative
    // TOCTOU guard. Dispatch is fire-and-forget, so rows_deleted is computed
    // agent-side (returned in the response record) and is NOT in this audit row.
    // The refusal classes, the 30 s repeat bound and the trailing `cid=` token are
    // those of /reenable.
    sink.Post("/fragments/echo/retention-paused/purge",
             [this](const httplib::Request& req, httplib::Response& res) {
                 constexpr std::string_view kFamily = echo_source::kPurgeTotal;
                 constexpr std::string_view kSurface = echo_source::kSurfaceDashboard;
                 auto session = auth_fn_(req, res);
                 if (!session) return;
                 if (!session->token_scope_service.empty()) {
                     // #2540: same explicit refusal as re-enable. The global gate this route
                     // asked before refused EVERY service-scoped token; a confined one purges
                     // through POST /api/v1/echo/retention-paused/purge, never this
                     // cookie-session fragment. Independent of device_id (no existence oracle).
                     res.status = 403;
                     res.set_content("<span class=\"echo-row-error\">Permission denied.</span>",
                                     "text/html; charset=utf-8");
                     audit_or_flag(req, res, "echo.source.purge", "denied", "command", "",
                                   "service_scoped_token_denied");
                     echo_source::count(metrics_, kFamily, kSurface, "denied");
                     return;
                 }
                 // CSRF same-site gate for this destructive cookie-authenticated POST
                 // (mirrors ca_routes.cpp ca.revoke / ca.import-chain). Reject a
                 // cross-origin OR header-less request before the irreversible dispatch —
                 // SameSite=Lax on the session cookie already blocks the naive cross-site
                 // top-level POST, this is defense-in-depth + convention. Programmatic
                 // callers use the structured POST /api/v1/echo/retention-paused/purge, not
                 // this dashboard fragment, so requiring an Origin/Referer here is safe.
                 {
                     const std::string origin = req.get_header_value("Origin");
                     const std::string referer = req.get_header_value("Referer");
                     const bool same_site =
                         !(origin.empty() && referer.empty()) &&
                         origin_is_same_site(req.get_header_value("Host"), origin, referer,
                                             csrf_trusted_origins_);
                     if (!same_site) {
                         audit_or_flag(req, res, "echo.source.purge", "denied", "command", "",
                                       "csrf_cross_origin");
                         echo_source::count(metrics_, kFamily, kSurface, "denied");
                         res.status = 403;
                         res.set_content(
                             "<span class=\"echo-row-error\">Cross-origin request refused.</span>",
                             "text/html; charset=utf-8");
                         return;
                     }
                 }
                 if (!dispatch_fn_) {
                     res.status = 503;
                     res.set_content("<span class=\"echo-row-error\">Dispatch unavailable.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "infra_unavailable");
                     return;
                 }

                 auto device_id = req.has_param("device_id") ? req.get_param_value("device_id")
                                                             : extract_form_value(req.body, "device_id");
                 auto source = req.has_param("source") ? req.get_param_value("source")
                                                       : extract_form_value(req.body, "source");

                 if (device_id.empty() || source.empty()) {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">"
                                     "device_id and source are required.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }
                 // #7811: the same id floor as reenable, before the scoped gate.
                 if (!auth::agent_id_is_audit_safe(device_id)) {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">Invalid device id.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }
                 // Same source scope as the frame (the four core diff sources); a
                 // forged form value is rejected rather than dispatched.
                 if (source != "process" && source != "tcp" && source != "service" &&
                     source != "user") {
                     res.status = 400;
                     res.set_content("<span class=\"echo-row-error\">"
                                     "Unknown source — must be one of "
                                     "process, tcp, service, user.</span>",
                                     "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "invalid_input");
                     return;
                 }

                 // #2540: Infrastructure:Delete on the posted device through the per-device
                 // scoped-permission chokepoint, the SOLE gate as on the REST purge twin (same
                 // refusal classes as reenable: 503 for an authorization that could not be
                 // evaluated, the 404 collapse for a denial; the real reason is audited).
                 const auto gate = probe_echo_scoped_perm(scoped_perm_fn_, req, "Infrastructure",
                                                          "Delete", device_id);
                 if (gate != ScopedGateOutcome::Admitted) {
                     audit_or_flag(req, res, "echo.source.purge",
                                   std::string(echo_source::admission_audit_result(gate)),
                                   "command", "",
                                   std::format("{} source={}",
                                               echo_source::refusal_detail(gate, false), source));
                     write_echo_scoped_refusal(res, gate);
                     echo_source::count(metrics_, kFamily, kSurface,
                                        echo_source::refusal_result(gate, false));
                     return;
                 }

                 // One dispatch per (device, source) per 30 s, held to the end of the request
                 // (see /reenable); a repeat writes no `attempted` row.
                 const std::string cooldown_key =
                     std::string("purge\x1f") + device_id + "\x1f" + source;
                 if (const auto wait = echo_action_cooldown_.try_acquire(cooldown_key, now_epoch())) {
                     res.status = 429;
                     res.set_header("Retry-After", std::to_string(*wait));
                     res.set_header(
                         "HX-Trigger",
                         refusal_toast_header(
                             std::format("This source was just purged. Wait {} second{} before "
                                         "trying again.",
                                         *wait, *wait == 1 ? "" : "s")
                                 .c_str()));
                     res.set_content("<span class=\"echo-row-error\">Please wait before "
                                     "repeating this action.</span>",
                                     "text/html; charset=utf-8");
                     audit_or_flag(req, res, "echo.source.purge", "denied", "command", "",
                                   std::format("rate_limited cooldown={}s device={} source={}",
                                               *wait, audit_token(device_id), source));
                     echo_source::count(metrics_, kFamily, kSurface, "rate_limited");
                     return;
                 }
                 echo_source::EchoActionCooldown::Slot slot{echo_action_cooldown_, cooldown_key};

                 // One correlation id ties this attempted row to every row written after it.
                 const std::string cid = detail::make_correlation_id();

                 // ADR-0033 section 9, "no audit row, no mutation" (#3619): purge is
                 // Destructive (it drops the device's Echo data), so the `attempted` row is
                 // stored before the dispatch; every refusal above returned first (none burns
                 // a row).
                 if (!audit_attempted(req, res, "echo.source.purge", "command", "",
                                      std::format("device={} source={} cid={}",
                                                  audit_token(device_id), source, cid),
                                      std::string("<span class=\"echo-row-error\""
                                                  " data-reason=\"audit_unavailable\">") +
                                          kEchoAuditRefusal + "</span>",
                                      kEchoAuditRefusal)) {
                     // A counted exit like every other one here, under its own value: this
                     // is an audit outage, not an RBAC refusal (`denied`).
                     echo_source::count(metrics_, kFamily, kSurface, "audit_unavailable");
                     return;
                 }
                 // Infrastructure:Delete on this device was admitted before the wait. With RBAC
                 // off the dispatch seam admits every human principal and echo.purge_source
                 // carries no ExecuteGate, so a JIT elevation that lapsed during the wait is
                 // caught only here (#3619 review). The gate writes its own refusal row.
                 if (const auto recheck = probe_echo_scoped_perm(scoped_perm_fn_, req,
                                                                 "Infrastructure", "Delete",
                                                                 device_id);
                     recheck != ScopedGateOutcome::Admitted) {
                     // Same outcome row as re-enable: `failure`, with the real cause.
                     audit_or_flag(req, res, "echo.source.purge", "failure", "command", "",
                                   std::format("{} device={} source={} cid={}",
                                               echo_source::refusal_detail(recheck, true),
                                               audit_token(device_id), source, cid));
                     write_echo_scoped_refusal(res, recheck);
                     echo_source::count(metrics_, kFamily, kSurface,
                                        echo_source::refusal_result(recheck, true));
                     return;
                 }

                 std::unordered_map<std::string, std::string> params;
                 params["source"] = source;
                 // CDX-R7-02: purge_source is DESTRUCTIVE (drops a device's Echo
                 // data), so narrowing to the caller's Execution:Execute visible
                 // set matters most here — a service-scoped token must not purge
                 // a device outside its service even if username visibility would
                 // admit it. The Ids arm of dispatch_confined drops an
                 // out-of-scope device_id; fail CLOSED if the derivation is unwired.
                 yuzu::server::DispatchCaller caller =
                     caller_fn_ ? caller_fn_(req)
                               : yuzu::server::DispatchCaller{
                                     .exec_visible = yuzu::server::authz::deny_all()};
                 // From here a dispatch is under way (see /reenable).
                 slot.dispatching(now_epoch());
                 auto dispatch_outcome =
                     dispatch_fn_("echo", "purge_source", {device_id}, /*scope_expr=*/"", params,
                                  caller);
                 auto& command_id = dispatch_outcome.command_id;
                 auto& sent = dispatch_outcome.sent;

                 // #7114: see the re-enable arm; the purge pair is a server literal too.
                 if (dispatch_outcome.denied) {
                     slot.nothing_sent();
                     const std::string token = respond_echo_dispatch_denied(
                         res, *dispatch_outcome.denied, "purge_source");
                     audit_or_flag(req, res, "echo.source.purge", "failure", "command", "",
                                   std::format("dispatch_denied reason={} device={} source={} cid={}",
                                               token, audit_token(device_id), source, cid));
                     echo_source::count(metrics_, kFamily, kSurface, token);
                     return;
                 }

                 if (sent == 0) {
                     slot.nothing_sent();
                     audit_or_flag(req, res, "echo.source.purge", "failure", "command", "",
                                   std::format("agent_not_connected source={} cid={}", source,
                                               cid));
                     res.status = 404;
                     res.set_content(kEchoAgentNotReachableHtml, "text/html; charset=utf-8");
                     echo_source::count(metrics_, kFamily, kSurface, "agent_not_connected");
                     return;
                 }

                 audit_or_flag(req, res, "echo.source.purge", "success", "command", command_id,
                               std::format("device={} source={} cid={}", audit_token(device_id),
                                           source, cid));
                 echo_source::count(metrics_, kFamily, kSurface, "success");

                 res.set_header("HX-Trigger",
                                std::format("{{\"showToast\":{{\"message\":\"Purging {} data on "
                                            "{}\",\"level\":\"success\"}}}}",
                                            source, html_escape(std::string{device_id})));
                 res.set_header("Cache-Control", "no-store, private");
                 res.set_header("Vary", "Cookie");
                 // The source stays paused (purge does not re-enable), so the row
                 // remains — replace the action buttons with a dispatched note; a
                 // Scan reconciles the (now-zero) counts.
                 res.set_content("<span class=\"echo-row-note\">Purge dispatched — Scan to "
                                 "refresh.</span>",
                                 "text/html; charset=utf-8");
             });

    spdlog::info("DashboardRoutes: registered fragment endpoints");
}

// ---------------------------------------------------------------------------
// parse_filters — extract f_<column_name>=value from request params
// ---------------------------------------------------------------------------

std::vector<FacetFilter> DashboardRoutes::parse_filters(const httplib::Request& req,
                                                        const std::vector<std::string>& cols) {
    std::vector<FacetFilter> filters;
    // cols[0] is "Agent" — skip it, field indices are 0-based after Agent. Two columns with one
    // key share one parameter: it filters the first of them.
    std::set<std::string> keys;
    for (size_t i = 1; i < cols.size(); ++i) {
        const std::string key = mangle_column_key(cols[i]);
        if (!keys.insert(key).second)
            continue;
        const std::string param_name = "f_" + key;
        auto val = req.get_param_value(param_name);
        if (val.empty()) {
            // Also try form-encoded body
            val = extract_form_value(req.body, param_name);
        }
        if (!val.empty()) {
            FacetFilter f;
            f.col_idx = static_cast<int>(i - 1);
            f.value = val;
            filters.push_back(f);
        }
    }
    return filters;
}

// ---------------------------------------------------------------------------
// resolve_visible_scope — D3 Response:Read visibility for the facet/scope
// surfaces (unwired visible_set_fn_ == legacy-open, nullopt)
// ---------------------------------------------------------------------------

std::optional<std::vector<std::string>> DashboardRoutes::resolve_visible_scope(
    const std::string& username) const {
    if (!visible_set_fn_) return std::nullopt;
    auto scope = visible_set_fn_(username);
    if (!scope) return std::nullopt;
    return std::vector<std::string>(scope->begin(), scope->end());
}

std::optional<std::vector<std::string>> DashboardRoutes::resolve_visible_scope(
    const auth::Session& session) const {
    if (auth::is_elevated(session)) return std::nullopt;
    return resolve_visible_scope(session.username);
}

// ---------------------------------------------------------------------------
// resolve_render_columns
// ---------------------------------------------------------------------------

DashboardRoutes::DefinitionRead
DashboardRoutes::read_definition(const std::string& definition_id) const {
    if (definition_id.empty() || !instruction_store_ || !instruction_store_->is_open())
        return std::optional<InstructionDefinition>{};
    return instruction_store_->get_definition(definition_id);
}

std::vector<std::string> DashboardRoutes::columns_of(const std::string& plugin,
                                                     const DefinitionRead& definition) {
    // ADR-0058: a failed read falls through to columns_for_plugin, same as a not-found one.
    if (definition && *definition && !(*definition)->result_schema.empty()) {
        ResponseTemplatesEngine engine;
        auto tmpl = engine.synthesise_default((*definition)->result_schema, plugin);
        if (!tmpl.columns.empty()) {
            std::vector<std::string> cols{"Agent"};
            cols.insert(cols.end(), tmpl.columns.begin(), tmpl.columns.end());
            return cols;
        }
    }
    return columns_for_plugin(plugin);
}

std::vector<std::string>
DashboardRoutes::resolve_render_columns(const std::string& plugin,
                                        const std::string& definition_id) const {
    return columns_of(plugin, read_definition(definition_id));
}

bool DashboardRoutes::has_row_discriminator(const DefinitionRead& definition) {
    return definition && *definition &&
           rs_matcher::result_schema_has_row_discriminator((*definition)->result_schema);
}

std::vector<std::string> DashboardRoutes::filter_columns(const std::string& plugin,
                                                         const DefinitionRead& definition) {
    return has_row_discriminator(definition) ? columns_of(plugin, definition)
                                             : columns_for_plugin(plugin);
}

// ---------------------------------------------------------------------------
// Results read/match primitives (shared by render_results and the Create Group paths)
// ---------------------------------------------------------------------------

/// A stored row is one frame (ResponseStore::store is a plain INSERT per RUNNING frame), so one
/// agent can own several rows: an "N agents" claim counts DISTINCT agent ids, never rows.
static int64_t distinct_agent_count(const std::vector<StoredResponse>& responses) {
    std::unordered_set<std::string> seen;
    for (const auto& r : responses)
        seen.insert(r.agent_id);
    return static_cast<int64_t>(seen.size());
}

/// The per-line predicate of the results table: every column filter (compared in the stored
/// form the facet lookups bind) AND the free-text Search term (any field, or the agent name).
static bool result_line_matches(const std::string& plugin,
                                const std::vector<std::string>& fields,
                                const std::string& agent_name,
                                const std::vector<FacetFilter>& filters,
                                const std::vector<std::string>& filter_stored_values,
                                const std::string& text_query) {
    for (std::size_t fi = 0; fi < filters.size(); ++fi) {
        const auto& f = filters[fi];
        if (f.col_idx > 0 && first_column_only_row(plugin, fields))
            return false;
        if (f.col_idx >= 0 && f.col_idx < static_cast<int>(fields.size())) {
            if (fields[f.col_idx] != filter_stored_values[fi])
                return false;
        }
    }
    if (!text_query.empty()) {
        for (const auto& fld : fields) {
            if (fld.find(text_query) != std::string::npos)
                return true;
        }
        return agent_name.find(text_query) != std::string::npos;
    }
    return true;
}

DashboardRoutes::MatchingResponses
DashboardRoutes::load_matching_responses(const std::string& command_id,
                                         const ResponseTierFilter& tier,
                                         const std::vector<FacetFilter>& filters) const {
    MatchingResponses out;
    if (!response_store_) {
        out.store_degraded = true;
        return out;
    }
    if (filters.empty()) {
        // No filters -- load all responses for this instruction. Byte-aware: the 50 MiB payload
        // cap is applied in SQL (ResponseStore::query_bounded), so the fetch never materialises
        // up to 10,000 full rows (each output is cut to 2 MiB at ingest) while holding a lease on
        // the shared Postgres pool. The scope is still applied by the caller, after the fetch: a
        // cut is therefore reported even when every dropped row was out of this caller's scope
        // (conservative, never silent).
        ResponseQuery q;
        q.limit = results_row_cap().load(); // the same row bound the filtered branch reads
        auto bounded_opt = response_store_->query_bounded(command_id, tier, q, std::nullopt,
                                                          export_body_byte_cap().load());
        out.store_degraded = !bounded_opt.has_value();
        if (bounded_opt) {
            out.result_truncated = bounded_opt->row_cap_hit || bounded_opt->byte_cap_hit;
            out.responses = std::move(bounded_opt->rows);
        }
        return out;
    }
    // Faceted index: matching response ids, then load them. Ask for one row more than the cap so
    // a cut is detectable exactly like the unfiltered branch (a silent cut would let a partial
    // set be presented -- and made into a group -- as complete). query_by_ids returns every
    // requested id that still exists and the tier admits, or nullopt (one IN-list SELECT, no byte
    // cut), so there is no second cut here to detect. Moved, not copied (`value_or` on an lvalue
    // would copy up to the row cap's worth of bodies).
    const int cap = results_row_cap().load();
    auto resp_ids_opt = response_store_->facet_response_ids(command_id, tier, filters, cap + 1, 0);
    out.store_degraded = !resp_ids_opt.has_value();
    auto resp_ids = std::move(resp_ids_opt).value_or(std::vector<int64_t>{});
    if (static_cast<int>(resp_ids.size()) > cap) {
        out.result_truncated = true;
        resp_ids.pop_back();
    }
    auto responses_opt = response_store_->query_by_ids(resp_ids, tier);
    out.store_degraded = out.store_degraded || !responses_opt.has_value();
    out.responses = std::move(responses_opt).value_or(std::vector<StoredResponse>{});
    return out;
}

std::optional<DashboardRoutes::TextMatch>
DashboardRoutes::agents_matching_text(const std::string& command_id, const ResponseTierFilter& tier,
                                      const std::string& plugin,
                                      const std::vector<FacetFilter>& filters,
                                      const std::string& text_query) const {
    auto loaded = load_matching_responses(command_id, tier, filters);
    if (loaded.store_degraded)
        return std::nullopt;

    std::vector<std::string> stored_values;
    stored_values.reserve(filters.size());
    for (const auto& f : filters)
        stored_values.push_back(facet_filter_stored_form(f.value));

    TextMatch match;
    match.truncated = loaded.result_truncated;
    std::unordered_set<std::string> seen;
    for (const auto& resp : loaded.responses) {
        if (seen.contains(resp.agent_id))
            continue;
        const auto agent_name = registry_ ? registry_->display_name(resp.agent_id) : resp.agent_id;
        for (const auto& line : split_output_lines(resp.output)) {
            if (result_line_matches(plugin, split_fields(plugin, line), agent_name, filters,
                                    stored_values, text_query)) {
                seen.insert(resp.agent_id);
                match.ids.push_back(resp.agent_id);
                break;
            }
        }
    }
    return match;
}

// ---------------------------------------------------------------------------
// render_results
// ---------------------------------------------------------------------------

std::string DashboardRoutes::render_results(
    const std::string& command_id, const ResponseTierFilter& tier, const std::string& plugin,
    const std::string& sort_col, const std::string& sort_dir, int page, int per_page,
    const std::vector<FacetFilter>& filters, const std::string& text_query,
    const std::string& definition_id, const std::string& template_id,
    const std::vector<std::string>& visible_columns, const authz::VisibleSet& scope,
    ForensicsServed* served, bool rows_omitted, const DefinitionRead* definition_read) {

    if (!response_store_) {
        return "<tbody id=\"results-tbody\"><tr><td class=\"empty-state\">"
               "Response store not available.</td></tr></tbody>";
    }

    const DefinitionRead own_read =
        definition_read ? DefinitionRead{} : read_definition(definition_id);
    const DefinitionRead& definition = definition_read ? *definition_read : own_read;
    if (!definition)
        return render_definition_unreadable_results();
    auto col_names = columns_of(plugin, definition);

    // Issue #254 (Phase 8.2): when a template specified a visible-column
    // subset, build the set of plugin column indices to render. Index 0
    // is the "Agent" pseudo-column which is always shown. Indices ≥ 1
    // are filtered by name match (case-insensitive). An empty
    // visible_columns list means "render everything" (legacy behaviour).
    std::vector<size_t> visible_indices; // includes 0 (Agent) when non-empty
    if (!visible_columns.empty()) {
        visible_indices.push_back(0); // Agent always
        for (size_t i = 1; i < col_names.size(); ++i) {
            for (const auto& vc : visible_columns) {
                if (vc.size() == col_names[i].size() &&
                    std::equal(col_names[i].begin(), col_names[i].end(), vc.begin(),
                               [](char a, char b) {
                                   return std::tolower(static_cast<unsigned char>(a)) ==
                                          std::tolower(static_cast<unsigned char>(b));
                               })) {
                    visible_indices.push_back(i);
                    break;
                }
            }
        }
    }
    auto is_visible = [&](size_t plugin_col_idx) {
        if (visible_indices.empty()) return true;
        for (auto idx : visible_indices) if (idx == plugin_col_idx) return true;
        return false;
    };

    // A definition that declares a row discriminator is shown and filtered by its declared
    // columns. The facet index holds the plugin's split, so every column filter is matched on each
    // stored line and the index is asked nothing (`index_filters`). The Search term stays on the
    // plugin's split.
    // ponytail: the per-line match reads what an unfiltered read reads, so it sees at most the row
    // and byte cap and reports partial beyond it; an index split by the dispatched action lifts
    // that.
    const bool row_discriminator = has_row_discriminator(definition);
    const bool match_declared = row_discriminator && !filters.empty();
    const std::vector<FacetFilter> no_filters;
    const auto& index_filters = match_declared ? no_filters : filters;

    // Phase 1: determine which responses match the filters (shared read, see
    // load_matching_responses). #2691: `store_degraded` keeps a failed read distinguishable from a
    // genuine zero-match answer through to the tbody empty-state and #result-summary below.
    auto loaded = load_matching_responses(command_id, tier, index_filters);
    std::vector<StoredResponse> responses = std::move(loaded.responses);
    bool store_degraded = loaded.store_degraded;
    // #4644 (row 6a): the read was cut by the row or byte cap, so the render says "partial".
    const bool result_truncated = loaded.result_truncated;
    int64_t total_agent_count = 0;
    if (index_filters.empty()) {
        total_agent_count = distinct_agent_count(responses);
    } else {
        // The agents behind the column filters, from the facet index. Only the table's summary
        // needs it (the Search-term group path counts agents itself, in agents_matching_text). A
        // degraded count also hides the "Create Group" button, the safer default for a
        // write-adjacent action on an uncertain count. Left unscoped, like facet_response_ids
        // (superseded by the #1712 in-handler recompute below).
        auto count_opt = response_store_->facet_agent_count(command_id, tier, index_filters);
        store_degraded = store_degraded || !count_opt.has_value();
        total_agent_count = count_opt.value_or(0);
    }

    // #1712 / #3290 Phase 2 — scope filter (the gate's composed
    // meet(management-group, service-scope) VisibleSet), applied BEFORE
    // total_agent_count is used anywhere below: a fleet-wide count served
    // to a confined caller is the same disclosure class this migration
    // closes, so `total_agent_count` is recomputed from the filtered set
    // rather than left at its pre-filter (facet_agent_count/response-count)
    // value. nullopt (TOP) ⇒ unfiltered, byte-identical to the pre-#1712
    // path for that caller class.
    if (scope) {
        std::vector<StoredResponse> visible;
        visible.reserve(responses.size());
        for (auto& r : responses) {
            if (authz::in_scope(scope, r.agent_id))
                visible.push_back(std::move(r));
        }
        responses.swap(visible);
        total_agent_count = distinct_agent_count(responses);
    }

    // Phase 2: parse output lines, apply per-line filters and text search
    struct ResultLine {
        std::string agent_name;
        std::vector<std::string> fields; // excludes Agent column
        std::size_t response_idx{0};     // index into `responses` (#4990: the row behind the line)
    };
    std::vector<ResultLine> all_lines;
    all_lines.reserve(responses.size() * 4);

    // The response text was scrubbed at ingest, so a typed filter is compared in the same stored
    // form the facet lookups bind (a raw NUL or invalid UTF-8 byte would never equal a cell).
    std::vector<std::string> filter_stored_values;
    filter_stored_values.reserve(filters.size());
    for (const auto& f : filters)
        filter_stored_values.push_back(facet_filter_stored_form(f.value));

    for (std::size_t resp_idx = 0; resp_idx < responses.size(); ++resp_idx) {
        const auto& resp = responses[resp_idx];
        auto agent_name = registry_ ? registry_->display_name(resp.agent_id)
                                     : resp.agent_id;
        auto lines = split_output_lines(resp.output);
        for (const auto& line : lines) {
            auto fields = split_fields(plugin, line);

            if (!result_line_matches(plugin, fields, agent_name, index_filters,
                                     filter_stored_values, text_query))
                continue;
            if (match_declared) {
                // A line that has no such column does not match.
                const auto cells = split_all_pipes(line);
                if (!std::ranges::all_of(filters,
                                         [&](const FacetFilter& f) {
                                             return f.col_idx < static_cast<int>(cells.size());
                                         }) ||
                    !result_line_matches(plugin, cells, agent_name, filters, filter_stored_values,
                                         {}))
                    continue;
            }

            ResultLine rl;
            rl.agent_name = agent_name;
            rl.fields = row_discriminator ? split_all_pipes(line) : std::move(fields);
            rl.response_idx = resp_idx;
            all_lines.push_back(std::move(rl));
        }
    }

    // #5700: with a Search term (or a View filter matched per line) the count is the agents behind
    // the lines that survived it, so the summary describes the same set the table shows.
    if (!text_query.empty() || match_declared) {
        std::unordered_set<std::string> seen;
        for (const auto& rl : all_lines)
            seen.insert(responses[rl.response_idx].agent_id);
        total_agent_count = static_cast<int64_t>(seen.size());
    }

    // Phase 3: sort
    int sort_idx = -1; // -1 = sort by agent name
    if (sort_col != "agent") {
        sort_idx = col_index_for_name(col_names, sort_col);
    }
    bool ascending = (sort_dir == "asc");

    // The background refresh renders no rows (rows_omitted): its order never shows, so skip the sort.
    if (!rows_omitted) {
        std::sort(all_lines.begin(), all_lines.end(),
                  [sort_idx, ascending](const ResultLine& a, const ResultLine& b) {
                      std::string va, vb;
                      if (sort_idx < 0) {
                          va = a.agent_name;
                          vb = b.agent_name;
                      } else {
                          va = (sort_idx < static_cast<int>(a.fields.size())) ? a.fields[sort_idx] : "";
                          vb = (sort_idx < static_cast<int>(b.fields.size())) ? b.fields[sort_idx] : "";
                      }
                      return ascending ? (va < vb) : (va > vb);
                  });
    }

    // Phase 4: paginate
    int64_t total_lines = static_cast<int64_t>(all_lines.size());
    int64_t total_pages = std::max(int64_t{1}, (total_lines + per_page - 1) / per_page);
    if (page > total_pages) page = static_cast<int>(total_pages);
    int64_t start = static_cast<int64_t>(page - 1) * per_page;
    int64_t end = std::min(start + per_page, total_lines);

    // #4990: the stored rows behind the lines this page shows (a degraded read serves none).
    if (served && !store_degraded) {
        std::set<std::size_t> shown;
        for (int64_t i = start; i < end; ++i)
            shown.insert(all_lines[i].response_idx);
        for (const auto idx : shown)
            served->note(responses[idx].plugin, forensics_plugins_);
    }

    // Phase 5: render HTML

    // Sort/page links name only the identity of the view. The live filters, Search term and
    // template come from the filter bar via hx-include="#filter-bar" on each control, so a
    // changed filter is never reverted by a URL baked at the previous render.
    auto base_url = [&](const std::string& new_sort, const std::string& new_dir,
                        int new_page) {
        std::string url = "/fragments/results?command_id=" + url_query_value(command_id) +
                          "&amp;plugin=" + url_query_value(plugin) +
                          "&amp;sort=" + url_query_value(new_sort) +
                          "&amp;dir=" + url_query_value(new_dir) +
                          "&amp;page=" + std::to_string(new_page) +
                          "&amp;per_page=" + std::to_string(per_page);
        if (!definition_id.empty())
            url += "&amp;definition_id=" + url_query_value(definition_id);
        return url;
    };
    // Shared by every sortable header and pager button (see kResultsSyncScope).
    const std::string sort_page_attrs =
        " hx-target=\"#results-tbody\" hx-include=\"#filter-bar\" hx-sync=\"" +
        std::string{kResultsSyncScope} + "\"";

    std::string html;
    html.reserve(all_lines.size() * 300 + 4096);

    // Compute the visible-column count once for colspans below.
    size_t visible_col_count =
        visible_indices.empty() ? col_names.size() : visible_indices.size();

    // Primary: tbody rows
    html += "<tbody id=\"results-tbody\">";
    if (store_degraded) {
        // #2691 (Doomgoose finding #7): distinguishable from a genuine
        // zero-match answer — the response store could not be read.
        html += "<tr><td colspan=\"" + std::to_string(visible_col_count) +
                "\" class=\"empty-state result-degrade-banner\"><b>Results unavailable.</b> "
                "The response store could not be read (Postgres pool/query degraded). "
                "This is <b>not</b> \"no results\" — retry shortly.</td></tr>";
    } else if (all_lines.empty()) {
        html += "<tr><td colspan=\"" + std::to_string(visible_col_count) +
                "\" class=\"empty-state\">No results match your filters.</td></tr>";
    } else if (!rows_omitted) {
        for (int64_t i = start; i < end; ++i) {
            const auto& rl = all_lines[i];
            // Data row
            html += "<tr class=\"result-row\" onclick=\"toggleDetail(this)\">";
            // Agent column (always visible when visible_indices is empty
            // OR contains 0; render_results currently always pushes 0).
            if (is_visible(0)) {
                html += "<td class=\"col-agent\" title=\"" + html_escape(rl.agent_name) +
                        "\">" + html_escape(rl.agent_name) + "</td>";
            }
            // Field columns — only render columns whose plugin index
            // (c + 1 because rl.fields skips Agent) is visible.
            for (size_t c = 0; c < rl.fields.size(); ++c) {
                if (!is_visible(c + 1)) continue;
                auto esc = html_escape(rl.fields[c]);
                // #4187: a cell whose raw value has a documented non-obvious
                // meaning (e.g. autoruns' enabled=unknown) gets an
                // explanatory title= instead of the value echoed back at
                // itself, plus a visible affordance so it's not hover-only
                // discoverable -- matches the retention-paused table's
                // existing badge-with-title precedent elsewhere in this file.
                auto hint = cell_hint_for(plugin, rl.fields, c);
                if (hint.empty()) {
                    html += "<td title=\"" + esc + "\">" + esc + "</td>";
                } else {
                    html += "<td class=\"cell-hint\" title=\"" +
                           html_escape(std::string{hint}) + "\">" + esc + "</td>";
                }
            }
            html += "</tr>";
            // Detail drawer — show every column regardless of template
            // visibility. The drawer is the "expand for full record"
            // affordance; hiding values there would defeat its purpose.
            html += "<tr class=\"result-detail\"><td colspan=\"" +
                    std::to_string(visible_col_count) +
                    "\"><div class=\"detail-content\">";
            html += "<div class=\"detail-label\">Agent</div>"
                    "<div class=\"detail-value\">" + html_escape(rl.agent_name) + "</div>";
            for (size_t c = 0; c < rl.fields.size(); ++c) {
                auto label = (c + 1 < col_names.size()) ? col_names[c + 1]
                                                         : ("Column " + std::to_string(c + 2));
                html += "<div class=\"detail-label\">" + html_escape(label) + "</div>"
                        "<div class=\"detail-value\">" + html_escape(rl.fields[c]) + "</div>";
            }
            html += "</div></td></tr>";
        }
    }
    html += "</tbody>";

    // OOB: thead with sort indicators
    html += "<thead id=\"results-thead\" hx-swap-oob=\"true\"><tr>";
    // Agent column header
    if (is_visible(0)) {
        auto new_dir = (sort_col == "agent" && sort_dir == "asc") ? "desc" : "asc";
        html += "<th class=\"col-agent sortable\" hx-get=\"" +
                base_url("agent", new_dir, 1) + "\"" + sort_page_attrs +
                " hx-indicator=\"#results-loading\">"
                "Agent";
        if (sort_col == "agent")
            html += (sort_dir == "asc") ? " &#9650;" : " &#9660;";
        html += "</th>";
    }
    // Other column headers
    for (size_t i = 1; i < col_names.size(); ++i) {
        if (!is_visible(i)) continue;
        const std::string col_key = mangle_column_key(col_names[i]);
        auto new_dir = (sort_col == col_key && sort_dir == "asc") ? "desc" : "asc";
        html += "<th class=\"sortable\" hx-get=\"" +
                base_url(col_key, new_dir, 1) + "\"" + sort_page_attrs +
                " hx-indicator=\"#results-loading\">" +
                html_escape(col_names[i]);
        if (sort_col == col_key)
            html += (sort_dir == "asc") ? " &#9650;" : " &#9660;";
        html += "</th>";
    }
    html += "</tr></thead>";

    // OOB: pagination
    // The data-* stamp is read by the page JS: the SSE-driven summary refresh rebuilds this view's
    // query from it. Always emitted, also for an empty result.
    html += "<nav id=\"result-pagination\" hx-swap-oob=\"true\" data-sort=\"" +
            html_escape(sort_col) + "\" data-dir=\"" + html_escape(sort_dir) +
            "\" data-page=\"" + std::to_string(page) + "\" data-per-page=\"" +
            std::to_string(per_page) + "\">";
    if (total_lines > 0) {
        html += "<span>Showing " + std::to_string(start + 1) + "-" +
                std::to_string(end) + " of " + std::to_string(total_lines) + "</span>";
        if (page > 1) {
            html += " <button class=\"btn-page\" hx-get=\"" +
                    base_url(sort_col, sort_dir, page - 1) + "\"" + sort_page_attrs +
                    ">Prev</button>";
        }
        if (page < static_cast<int>(total_pages)) {
            html += " <button class=\"btn-page\" hx-get=\"" +
                    base_url(sort_col, sort_dir, page + 1) + "\"" + sort_page_attrs +
                    ">Next</button>";
        }
    }
    html += "</nav>";

    // OOB: summary with group-creation affordance
    html += "<div id=\"result-summary\" hx-swap-oob=\"true\">";
    // Inspect only returned rows inside the operator's scope, including terminal-only rows.
    if (std::ranges::any_of(responses, echo_row_is_partial))
        html += "<span class=\"result-degrade-banner\">The stored Echo results include partial data.</span>";
    if (store_degraded) {
        html += "<span class=\"result-degrade-banner\">store degraded — count unavailable</span>";
    } else if (total_lines > 0) {
        html += std::to_string(total_lines) + " result" +
                (total_lines != 1 ? "s" : "") + " across " +
                std::to_string(total_agent_count) + " agent" +
                (total_agent_count != 1 ? "s" : "");
        if (result_truncated) {
            html += " <span class=\"result-degrade-banner\" data-result-truncated=\"true\">"
                    "truncated: the 10,000-row / 50 MiB read cap was reached, so these "
                    "rows and counts are partial</span>";
        }

        // Confined-caller withhold (Gate 6 enterprise-readiness finding): /fragments/create-group-
        // form and /api/dashboard/group-from-results gate on ManagementGroup:Write only -- a
        // DIFFERENT securable, unrelated to this caller's Response:Read confinement. Both do
        // intersect their agent set with the caller's visible scope (ADR-0017 "Doc honesty"/#3489),
        // but when scope is engaged the button is withheld rather than offering an entry point
        // whose count is then scoped down by a route gated on another securable. It is withheld
        // for a filter matched per line too: both group routes read the plugin's columns and
        // the facet index, so they would not apply it.
        if ((!filters.empty() || !text_query.empty()) && total_agent_count > 0 && !scope &&
            !match_declared) {
            // Build filter params for the create-group-form URL
            std::string filter_params;
            for (const auto& f : filters) {
                if (f.col_idx >= 0 && f.col_idx + 1 < static_cast<int>(col_names.size())) {
                    const std::string pname = "f_" + mangle_column_key(col_names[f.col_idx + 1]);
                    filter_params += "&amp;" + url_query_value(pname) + "=" + url_query_value(f.value);
                }
            }
            html += " <button class=\"btn-create-group\" hx-get=\"/fragments/create-group-form"
                    "?command_id=" + url_query_value(command_id) +
                    "&amp;plugin=" + url_query_value(plugin) + filter_params +
                    (text_query.empty() ? std::string{}
                                        : "&amp;q=" + url_query_value(text_query)) +
                    "\" hx-target=\"#group-form-slot\" hx-swap=\"innerHTML\" hx-sync=\"" +
                    std::string{kResultsSyncScope} + "\">"
                    "Create Group from " + std::to_string(total_agent_count) +
                    " Agent" + (total_agent_count != 1 ? "s" : "") + "</button>";
        }
    } else if (result_truncated) {
        // Nothing parsed into a visible line, but the read itself was cut: do not let an empty
        // summary read as "complete, no results".
        html += "<span class=\"result-degrade-banner\" data-result-truncated=\"true\">"
                "truncated: the 10,000-row / 50 MiB read cap was reached, so these rows "
                "and counts are partial</span>";
    }
    // #5623: static text only, never the filter value. Applies to every filter the facet index
    // answers: a request filter, and a saved-view default unless it is matched per line. No
    // result or count changes.
    if (any_filter_value_too_long(index_filters)) {
        html += " <span class=\"result-degrade-banner\" data-filter-too-long=\"true\">"
                "A filter value is longer than " + std::to_string(kMaxFacetValueBytes) +
                " bytes. Newly stored responses do not index values that long, so this "
                "filter may match nothing. Clear the filter and use the Search box; if the filter "
                "comes from the View, tick 'View without saved filters'.</span>";
    }
    html += "</div>";

    // Issue #587 — OOB chart deck. When the dispatched command came from an
    // InstructionDefinition that has a `spec.visualization`, populate
    // #chart-deck-host with one chart-card div per configured chart.
    // yuzu-charts.js (loaded in dashboard.html) re-runs auto-render on
    // htmx:afterSettle and fetches each chart's REST URL independently.
    // When no definition_id is supplied or the definition has no charts,
    // we still emit an empty <div> so any prior chart deck from a previous
    // command is cleared.
    int chart_count = 0;
    if (*definition)
        chart_count = VisualizationEngine::count((*definition)->visualization_spec);
    html += R"(<div id="chart-deck-host" hx-swap-oob="innerHTML">)";
    // command_id is request-supplied and becomes a path segment below: no chart
    // URL for an empty, `.` or `..` value (browsers collapse dot segments).
    if (chart_count > 0 && path_segment_ok(command_id)) {
        html += R"(<div class="yuzu-chart-deck">)";
        for (int i = 0; i < chart_count; ++i) {
            html += R"(<div class="yuzu-chart-card" data-yuzu-chart-url=")";
            html += "/api/v1/executions/" + url_path_segment(command_id) +
                    "/visualization?definition_id=" + url_query_value(definition_id) +
                    "&amp;index=" + std::to_string(i);
            html += R"("></div>)";
        }
        html += "</div>";
    }
    html += "</div>";

    return html;
}

// ---------------------------------------------------------------------------
// render_filter_bar
// ---------------------------------------------------------------------------

std::string DashboardRoutes::render_filter_bar(const std::string& command_id,
                                                const ResponseTierFilter& tier,
                                                const std::string& plugin,
                                                const std::string& definition_id,
                                                const std::string& template_id,
                                                const std::string& username,
                                                bool elevated) {
    const DefinitionRead definition = read_definition(definition_id);
    const auto cols = filter_columns(plugin, definition);
    // A two-cell plugin's facet index holds a key and the rest of the line, so past the first
    // declared column it has no values to offer.
    const bool two_cell_rows =
        has_row_discriminator(definition) && columns_for_plugin(plugin).size() == 3;
    // JIT-elevated sessions get the full-fleet view (nullopt), matching
    // auth_routes.cpp's is_elevated short-circuit: RBAC re-derivation from
    // username alone cannot see the session's in-memory elevated_until, so
    // it must never be consulted for an elevated caller (would otherwise
    // silently scope an admin down to nothing rather than up to everything).
    auto agent_scope = elevated ? std::nullopt : resolve_visible_scope(username);

    std::string html;
    // The SSE-driven summary refresh is issued from this form. `drop` discards a refresh issued
    // while any results request is in flight: it is never queued, so an aborted request cannot
    // release a stale queued refresh, and the in-flight user request renders the summary itself.
    html += "<form id=\"filter-bar\" class=\"filter-bar\" hx-sync=\"this:drop\">"
            "<input type=\"hidden\" name=\"command_id\" value=\"" +
            html_escape(command_id) + "\">"
            "<input type=\"hidden\" name=\"plugin\" value=\"" +
            html_escape(plugin) + "\">";
    if (!definition_id.empty()) {
        html += "<input type=\"hidden\" name=\"definition_id\" value=\"" +
                html_escape(definition_id) + "\">";
    }

    if (!definition) {
        html += "<span class=\"result-degrade-banner\">Filters unavailable: the instruction "
                "definition could not be read. Retry shortly.</span></form>";
        return html;
    }

    // Issue #254 (Phase 8.2) — response template selector.
    // Rendered as the first control in the filter bar so operators can
    // pick a saved view without scrolling. The synthesised default
    // (kDefaultId) is always available, even when no operator templates
    // are authored. Selecting an option triggers an HTMX swap of
    // /fragments/results with template_id=<chosen>; the route handler
    // resolves the template and applies sort/filter/columns defaults.
    if (*definition) {
        const auto& def = **definition;
        ResponseTemplatesEngine engine;
        std::vector<ResponseTemplate> templates;
        if (auto parsed = engine.parse(def.response_templates_spec); parsed)
            templates = std::move(*parsed);
        // The dropdown lists the synthesised default first when no
        // operator template is marked default; otherwise it omits
        // the synth default and uses the operator default instead.
        bool operator_has_default = false;
        for (const auto& t : templates)
            if (t.is_default) {
                operator_has_default = true;
                break;
            }
        std::string current =
            template_id.empty() ? std::string(ResponseTemplatesEngine::kDefaultId) : template_id;
        html += "<label>View</label>";
        html += "<select name=\"template_id\""
                " hx-get=\"/fragments/results\" hx-target=\"#results-tbody\""
                " hx-include=\"#filter-bar\" hx-indicator=\"#results-loading\""
                " hx-sync=\"" +
                std::string{kResultsSyncScope} + "\">";
        if (!operator_has_default) {
            html += "<option value=\"" + html_escape(ResponseTemplatesEngine::kDefaultId) + "\"";
            if (current == ResponseTemplatesEngine::kDefaultId)
                html += " selected";
            html += ">Default</option>";
        }
        for (const auto& t : templates) {
            html += "<option value=\"" + html_escape(t.id) + "\"";
            if (current == t.id)
                html += " selected";
            html += ">" + html_escape(t.name);
            if (t.is_default)
                html += " (default)";
            html += "</option>";
        }
        html += "</select>";
        // #5638: a View's authored equals filters are defaults, applied only while the
        // operator sets none. This per-request switch (never persisted) shows the data
        // without them; it never drops a filter the operator set.
        const bool has_equals_default =
            std::any_of(templates.begin(), templates.end(), [](const ResponseTemplate& t) {
                return std::any_of(
                    t.filters.begin(), t.filters.end(),
                    [](const ResponseTemplateFilter& f) { return f.op == "equals"; });
            });
        if (has_equals_default) {
            html += "<label class=\"view-filters-toggle\">"
                    "<input type=\"checkbox\" name=\"view_filters\" value=\"off\""
                    " hx-get=\"/fragments/results\" hx-target=\"#results-tbody\""
                    " hx-include=\"#filter-bar\" hx-indicator=\"#results-loading\""
                    " hx-sync=\"" +
                    std::string{kResultsSyncScope} +
                    "\">"
                    " View without saved filters</label>";
        }
    }

    // Per-column filter controls (skip Agent at index 0): one per parameter key, as parse_filters
    // reads them.
    std::set<std::string> keys;
    for (size_t i = 1; i < cols.size(); ++i) {
        const std::string key = mangle_column_key(cols[i]);
        if (!keys.insert(key).second)
            continue;
        // A declared column name is definition content, so escape it for the attribute.
        const std::string param_name = html_escape("f_" + key);

        // Get distinct facet values for this column
        int col_idx = static_cast<int>(i - 1);
        std::vector<FacetValue> facet_vals;
        bool facet_degraded = false;
        const bool unindexed = two_cell_rows && col_idx > 0;
        if (response_store_ && !unindexed) {
            auto facet_opt = response_store_->facet_values(command_id, tier, col_idx, agent_scope);
            facet_degraded = !facet_opt.has_value();
            facet_vals = std::move(facet_opt).value_or(std::vector<FacetValue>{});
        }

        html += "<label>" + html_escape(cols[i]) + "</label>";

        // #2691 (Gate 4 consistency-auditor): a degraded read must not render
        // as an empty "All" dropdown — that's indistinguishable from "this
        // column genuinely has no other values", right next to a results
        // table that correctly banners the same degrade. Disable the control
        // instead of silently offering a filter that can't be trusted.
        if (facet_degraded) {
            html += "<select name=\"" + param_name + "\" disabled title=\"Filter values "
                    "unavailable — response store degraded\">"
                    "<option value=\"\">(unavailable)</option></select>";
        } else if (!unindexed && facet_vals.size() <= 20) {
            // Dropdown for small cardinality
            html += "<select name=\"" + param_name + "\""
                    " hx-get=\"/fragments/results\" hx-target=\"#results-tbody\""
                    " hx-include=\"#filter-bar\" hx-indicator=\"#results-loading\""
                    " hx-sync=\"" + std::string{kResultsSyncScope} + "\">"
                    "<option value=\"\">All</option>";
            for (const auto& fv : facet_vals) {
                html += "<option value=\"" + html_escape(fv.value) + "\">" +
                        html_escape(fv.value) + " (" + std::to_string(fv.line_count) +
                        ")</option>";
            }
            html += "</select>";
        } else {
            // Text input for high cardinality or an unindexed column
            html += "<input type=\"text\" name=\"" + param_name + "\""
                    " placeholder=\"Filter " + html_escape(cols[i]) + "...\""
                    " hx-get=\"/fragments/results\" hx-target=\"#results-tbody\""
                    " hx-include=\"#filter-bar\" hx-indicator=\"#results-loading\""
                    " hx-trigger=\"input changed delay:300ms\""
                    " hx-sync=\"" + std::string{kResultsSyncScope} + "\">";
        }
    }

    // Free-text search
    html += "<label>Search</label>"
            "<input type=\"search\" name=\"q\" placeholder=\"Free text...\""
            " hx-get=\"/fragments/results\" hx-target=\"#results-tbody\""
            " hx-include=\"#filter-bar\" hx-indicator=\"#results-loading\""
            " hx-trigger=\"input changed delay:300ms\""
            " hx-sync=\"" + std::string{kResultsSyncScope} + "\">";

    html += "</form>";
    return html;
}

// ---------------------------------------------------------------------------
// render_create_group_form
// ---------------------------------------------------------------------------

std::string DashboardRoutes::render_create_group_form(
    const std::string& command_id, const std::string& plugin,
    const std::vector<FacetFilter>& filters, std::optional<int64_t> agent_count,
    const std::string& text_query, bool partial) {

    auto& col_names = columns_for_plugin(plugin);

    std::string html;
    html += "<form class=\"create-group-form\""
            " hx-post=\"/api/dashboard/group-from-results\" hx-swap=\"none\""
            " hx-indicator=\"#group-form-slot\">"
            "<input type=\"hidden\" name=\"command_id\" value=\"" +
            html_escape(command_id) + "\">"
            "<input type=\"hidden\" name=\"plugin\" value=\"" +
            html_escape(plugin) + "\">";

    // Include current filter values as hidden fields
    for (const auto& f : filters) {
        if (f.col_idx >= 0 && f.col_idx + 1 < static_cast<int>(col_names.size())) {
            const std::string pname = "f_" + mangle_column_key(col_names[f.col_idx + 1]);
            html += "<input type=\"hidden\" name=\"" + pname + "\" value=\"" +
                    html_escape(f.value) + "\">";
        }
    }

    // #5700: the Search term is part of the group definition and travels with the filters.
    if (!text_query.empty()) {
        html += "<input type=\"hidden\" name=\"q\" value=\"" + html_escape(text_query) + "\">";
    }

    std::string count_hint;
    if (partial) {
        // The read behind the count was cut by the read cap: the count is not the group, and the
        // POST refuses a cut read, so the submit is disabled rather than offered and refused.
        count_hint = "The result set was cut by the read cap, so the agent count is partial. "
                     "Narrow the filters or the Search term before creating a group.";
    } else if (agent_count.has_value() && any_filter_value_too_long(filters)) {
        // #5623: a value over the ingest bound is not indexed in newly stored responses, so the
        // count can be 0 or an undercount. Say so instead of presenting it as the answer; static
        // text, never the value.
        count_hint = "A filter value is longer than " + std::to_string(kMaxFacetValueBytes) +
                     " bytes. Newly stored responses do not index values that long, so the "
                     "agent count may be wrong.";
    } else if (agent_count.has_value()) {
        count_hint = std::to_string(*agent_count) + " agent" + (*agent_count != 1 ? "s" : "") +
                    " will be added";
    } else {
        // #2691 (Doomgoose finding #7): the store read degraded — say so,
        // never silently claim "0 agents" (a materially different, wrong
        // answer the operator could act on by submitting an empty group).
        count_hint = "agent count unavailable (store degraded) — submitting now will add "
                     "whichever agents match at write time";
    }
    html += "<input name=\"group_name\" type=\"text\" placeholder=\"Group name\""
            " required maxlength=\"128\" autofocus>"
            " <button type=\"submit\"" + std::string{partial ? " disabled" : ""} +
            ">Create Static Group</button>"
            " <span class=\"form-hint\">" + count_hint + "</span></form>";

    return html;
}

// ---------------------------------------------------------------------------
// render_scope_list
// ---------------------------------------------------------------------------

std::string DashboardRoutes::render_scope_list(const std::string& selected,
                                                const std::string& username) {
    std::string html;
    html.reserve(4096);

    // "All Agents" item
    html += "<div class=\"scope-item";
    if (selected == "__all__") html += " selected";
    html += "\" data-scope=\"__all__\" onclick=\"selectScope(this)\">"
            "<span class=\"scope-item-name scope-item-all\">All Agents</span>"
            "<span class=\"scope-item-meta\">Broadcast to every connected agent</span>"
            "</div>";

    // Groups section
    if (mgmt_group_store_) {
        // Checked reads: a degraded store must not drop the Groups section as if there were
        // none, nor show "0 agents" for a group whose count could not be read. One GROUP BY read
        // replaces a get_members() round trip per group.
        const auto groups_read = mgmt_group_store_->list_groups_checked();
        const auto counts_read =
            groups_read ? mgmt_group_store_->count_members_by_group_checked() : std::nullopt;
        if (!groups_read || !counts_read) {
            html += "<div class=\"scope-section-header\">Groups</div>"
                    "<div class=\"scope-item-meta\">Groups could not be read just now. Reload to "
                    "try again.</div>";
        } else if (!groups_read->empty()) {
            html += "<div class=\"scope-section-header\">Groups</div>";
            for (const auto& g : *groups_read) {
                const auto count_it = counts_read->find(g.id);
                const std::size_t member_count =
                    count_it == counts_read->end() ? 0 : count_it->second;
                std::string scope_key = "group:" + g.id;

                html += "<div class=\"scope-item";
                if (selected == scope_key) html += " selected";
                html += "\" data-scope=\"" + html_escape(scope_key) +
                        "\" onclick=\"selectScope(this)\">"
                        "<span class=\"scope-item-name\">" +
                        html_escape(g.name) + "</span>"
                        "<span class=\"scope-item-meta\">" +
                        std::to_string(member_count) + " agent" +
                        (member_count != 1 ? "s" : "") + " &middot; " +
                        html_escape(g.membership_type) + "</span></div>";
            }
        }
    }

    // Individual agents section
    if (agents_json_fn_) {
        auto agents_json_str = agents_json_fn_();
        auto agents_arr = nlohmann::json::parse(agents_json_str, nullptr, false);
        if (agents_arr.is_array()) {
            std::sort(agents_arr.begin(), agents_arr.end(),
                      [](const nlohmann::json& a, const nlohmann::json& b) {
                          return a.value("agent_id", "") < b.value("agent_id", "");
                      });

            html += "<div class=\"scope-section-header\">Agents</div>";
            for (const auto& a : agents_arr) {
                auto id = a.value("agent_id", "");
                auto hostname = a.value("hostname", "");
                auto os = a.value("os", "?");
                auto arch = a.value("arch", "?");
                auto version = a.value("agent_version", "");
                auto short_id = (id.size() > 12) ? id.substr(0, 12) : id;

                html += "<div class=\"scope-item";
                if (selected == id) html += " selected";
                html += "\" data-scope=\"" + html_escape(id) +
                        "\" onclick=\"selectScope(this)\">"
                        "<span class=\"scope-item-name\"><span class=\"online-dot\" title=\"Online\" role=\"img\" aria-label=\"Online\"></span>" +
                        html_escape(hostname.empty() ? id : hostname) +
                        "</span><span class=\"scope-item-meta\">" +
                        html_escape(short_id) + " &middot; " +
                        html_escape(os) + "/" + html_escape(arch) +
                        (version.empty() ? "" : " &middot; v" + html_escape(version)) +
                        "</span></div>";
            }

            // OOB: agent count badge
            auto count = agents_arr.size();
            html += "<span id=\"agent-count\" class=\"scope-count\" hx-swap-oob=\"true\">" +
                    std::to_string(count) + " agent" +
                    (count != 1u ? "s" : "") + "</span>";

            // Hidden data carrier
            html += "<div id=\"scope-data\" data-agents=\"" +
                    html_escape(agents_arr.dump()) +
                    "\" style=\"display:none\"></div>";
        }
    }

    return html;
}

// ---------------------------------------------------------------------------
// render_echo_retention_paused — Phase 15.A retention-paused source list
// ---------------------------------------------------------------------------
//
// Reads THIS OPERATOR'S most-recent echo.status scan (per-username state),
// queries the response store for that command_id, **filters responses to
// the operator's visible agents**, parses each agent's
// `config|<source>_enabled|false` lines plus the matching paused_at /
// rows / oldest_ts companions, and returns an HTML table fragment.
//
// Per-username state + visibility filter together close the Gate 2
// governance HIGH finding (cross-operator data leak via shared scan slot).
//
// Empty states (no scan run yet, scan returned zero rows) render as
// informational placeholders rather than table-with-zero-rows so the
// operator gets actionable guidance.

// #4027: the data-gathering half, extracted from render_echo_retention_paused so the
// HTML fragment renderer below AND the new GET /api/v1/echo/retention-paused REST twin
// + list_echo_retention_paused MCP twin all read the SAME scan state / response store /
// visibility filter exactly once (api-twin-recipe.md Rule 1) rather than the REST/MCP
// surface re-deriving it. `store_degraded` covers BOTH "response_store_ was never
// wired" and "the store was wired but the query itself failed" — the caller (the HTML
// renderer's empty-state branch, or the JSON builder) doesn't need the distinction,
// only "was this data trustworthy."
EchoRetentionPausedScan
DashboardRoutes::gather_echo_retention_paused(const std::string& username,
                                             const authz::VisibleSet& extra_scope,
                                             bool extra_scope_is_authoritative) const {
    EchoRetentionPausedScan scan;
    {
        std::lock_guard<std::mutex> lk(echo_scan_mu_);
        auto it = echo_scans_by_user_.find(username);
        if (it != echo_scans_by_user_.end()) {
            scan.scan_id = it->second.command_id;
            scan.scan_count = it->second.dispatched_count;
            scan.scan_at = it->second.dispatched_at;
        }
    }
    if (scan.scan_id.empty())
        return scan; // no scan yet for this operator
    if (!response_store_) {
        scan.store_degraded = true;
        return scan;
    }

    // Build the operator's visible-agent allow-set so we can filter the
    // raw response stream against it. Defense-in-depth: even if the scan
    // dispatch already scoped to visible agents, a separate operator who
    // shares the command_id (no longer possible after per-user state but
    // kept for layered safety) still cannot see out-of-scope data.
    // ADR-0042: nullopt (store degraded) → empty visible set (fail-closed: the
    // filter admits nothing rather than the un-scoped raw stream).
    std::unordered_set<std::string> visible_set;
    if (mgmt_group_store_) {
        if (auto visible_ids = mgmt_group_store_->get_visible_agents(username)) {
            visible_set.reserve(visible_ids->size());
            for (auto& v : *visible_ids) visible_set.insert(std::move(v));
        }
    }

    // Pull every response stored for the scan command_id. #2691 (Doomgoose
    // finding #7): still degrades to empty for the row-building logic below
    // (ADR-0039 deny-or-benign), but `store_degraded` is threaded to the
    // empty-state render so "store couldn't be read" doesn't get reported as
    // "every collector is running normally" — the operator-facing claim this
    // view exists to make.
    //
    // #4644 (row 6a): the read is byte-aware (ResponseStore::query_bounded applies the
    // 50 MiB payload cap in SQL), because a buggy or hostile agent can store many large
    // responses under one command_id. A cut is NOT silent: dropped rows would read as agents
    // that never answered, i.e. as "collecting normally", so `result_truncated_by_cap` is set
    // and every surface (HTML banner, REST/MCP JSON) reports the result as partial.
    ResponseQuery q;
    q.limit = 10000;
    // #4990: the scan is an Echo dispatch the server issued itself (fixed plugin, not Forensics).
    const auto tier = ResponseTierFilter::for_fixed_plugin_poll(forensics_plugins_);
    auto bounded_opt = response_store_->query_bounded(scan.scan_id, tier, q, std::nullopt,
                                                      export_body_byte_cap().load());
    scan.store_degraded = !bounded_opt.has_value();
    std::vector<StoredResponse> responses;
    if (bounded_opt) {
        scan.result_truncated_by_cap = bounded_opt->row_cap_hit || bounded_opt->byte_cap_hit;
        responses = std::move(bounded_opt->rows);
    }

    // Each response is from one agent. Parse each line for
    //   config|<source>_enabled|<value>
    //   config|<source>_paused_at|<ts>
    //   config|<source>_rows|<count>        (the hourly count)
    //   config|<source>_oldest_ts|<ts>
    // and emit one row for every (agent, source) pair where `<source>_enabled` ==
    // "false". Sources with `enabled=true` are dropped — callers want the *paused*
    // set, not the whole fleet.

    // #561 — a malicious or buggy agent can spam many responses under one
    // command_id (no (command_id, agent_id) uniqueness at the write path). Dedup
    // to the most-recent response per agent BEFORE the per-response parse, so
    // render work is bounded to O(visible_agents × sources), not O(responses).
    // (The store-side per-pair cap is the complementary defence.)
    //
    // Recency uses ONLY `received_at_ms` — the SERVER ingest stamp, which the
    // agent cannot forge. We deliberately do NOT fall back to the agent-claimed
    // `timestamp`: a compromised agent could backdate it to make a stale
    // "enabled=true" response win the dedup and hide its actually-paused/errored
    // state (the exact thing #560 surfaces). Legacy pre-v3 rows (received_at_ms
    // == 0) sort as oldest and lose to any stamped response — correct.
    auto resp_recency = [](const StoredResponse& r) -> int64_t { return r.received_at_ms; };
    std::unordered_map<std::string, const StoredResponse*> latest_by_agent;
    latest_by_agent.reserve(responses.size());
    for (const auto& resp : responses) {
        auto [it, inserted] = latest_by_agent.try_emplace(resp.agent_id, &resp);
        if (!inserted && resp_recency(resp) >= resp_recency(*it->second))
            it->second = &resp;
    }

    for (const auto& [dedup_agent_id, resp_ptr] : latest_by_agent) {
        const StoredResponse& resp = *resp_ptr;
        // Visibility gate: drop responses from agents the operator cannot
        // see. If mgmt_group_store_ is unavailable, fail closed (drop all
        // — operator sees an empty list rather than unscoped data).
        // #4027 fix round: `extra_scope` (nullopt/TOP for the HTML fragment
        // caller, `FleetReadGate::scope` for the REST/MCP twins) is ANDed
        // in here for the fragment caller — a row dropped by either axis
        // counts toward `agents_filtered_out_of_scope` the same way, so the
        // honesty counters never silently disagree with what `rows` actually
        // holds.
        //
        // #4143 review fix (BLOCKING): for the REST/MCP twins
        // (`extra_scope_is_authoritative`), `extra_scope` (= `gate.scope`,
        // ADR-0017-authorized) is the SOLE filter — `visible_set`'s
        // direct-membership-only check is skipped, so an ancestor-scoped
        // (not direct-member) admitted operator no longer has their rows
        // silently dropped by the older resolver. See set_all_devices_fn's
        // doc comment (echo_tree_routes.hpp) for the identical rationale on
        // the two device pickers.
        const bool out_of_scope = extra_scope_is_authoritative
                                       ? !authz::in_scope(extra_scope, resp.agent_id)
                                       : (!visible_set.contains(resp.agent_id) ||
                                          !authz::in_scope(extra_scope, resp.agent_id));
        if (out_of_scope) {
            ++scan.agents_filtered_out_of_scope;
            continue;
        }
        ++scan.agents_responded;
        std::unordered_map<std::string, std::string> kv;
        auto lines = split_output_lines(resp.output);
        for (const auto& line : lines) {
            if (!line.starts_with("config|")) continue;
            // line shape: config|<key>|<value>
            auto first_pipe = line.find('|', 7);
            if (first_pipe == std::string::npos) continue;
            std::string key = line.substr(7, first_pipe - 7);
            std::string val = line.substr(first_pipe + 1);
            kv[std::move(key)] = std::move(val);
        }

        bool any_paused_for_this_agent = false;
        // Iterate the four canonical sources. Hardcoding here is fine — these
        // are stable across the project; new sources land via Echo registry
        // changes, and the dashboard list is robust to unknown sources by
        // simply not rendering them (they will surface in PR-A.6 follow-up).
        for (const char* source : {"process", "tcp", "service", "user"}) {
            std::string enabled_key = std::string{source} + "_enabled";
            auto it = kv.find(enabled_key);
            if (it == kv.end()) continue;          // source not reported by this agent
            if (it->second == "true") continue;    // collecting normally — not paused
            // #560 — tri-state: "false" is genuinely paused; ANYTHING ELSE
            // ("errored" from a corrupt/tampered agent DB, or a garbage value)
            // must surface with a value-error badge, NOT be silently dropped
            // (silent omission shows clean state for an actually-paused source).
            const bool value_error = (it->second != "false");

            EchoPausedSourceRow row;
            row.agent_id = resp.agent_id;
            row.agent_display = registry_ ? registry_->display_name(resp.agent_id)
                                          : resp.agent_id;
            row.source = source;
            row.value_error = value_error;
            if (value_error)
                row.enabled_raw = it->second;
            if (auto p = kv.find(std::string{source} + "_paused_at");
                p != kv.end()) {
                try { row.paused_at = std::stoll(p->second); } catch (...) {}
            }
            // Row count: `<src>_rows` is the hourly count.
            if (auto lr = kv.find(std::string{source} + "_rows"); lr != kv.end()) {
                try { row.hourly_rows = std::stoll(lr->second); } catch (...) {}
            }
            if (auto ot = kv.find(std::string{source} + "_oldest_ts");
                ot != kv.end()) {
                try { row.oldest_ts = std::stoll(ot->second); } catch (...) {}
            }
            scan.rows.push_back(std::move(row));
            any_paused_for_this_agent = true;
        }
        if (!any_paused_for_this_agent) ++scan.agents_with_no_paused_sources;
    }

    return scan;
}

std::string DashboardRoutes::render_echo_retention_paused(
    const std::string& username, bool can_execute, bool can_delete,
    const authz::VisibleSet& gate_scope, bool scope_is_authoritative) const {
    EchoRetentionPausedScan scan =
        gather_echo_retention_paused(username, gate_scope, scope_is_authoritative);
    const std::string& scan_id = scan.scan_id;
    const int scan_count = scan.scan_count;
    const int64_t scan_at = scan.scan_at;
    const bool store_degraded = scan.store_degraded;
    const int agents_responded = scan.agents_responded;
    const int agents_with_no_paused_sources = scan.agents_with_no_paused_sources;
    const int agents_filtered_out_of_scope = scan.agents_filtered_out_of_scope;
    // Local, mutable alias (the HTML rendering below sorts in place) so the
    // unchanged HTML-building code (which iterates `rows` and reads
    // `EchoPausedSourceRow` fields) needs no further edits.
    std::vector<EchoPausedSourceRow>& rows = scan.rows;

    // One sentence on every return path: paused rows are held in place, not pruned.
    static constexpr const char* kPausedHint =
        "<p class=\"hint\">A paused source is never pruned, so its hourly rows keep their "
        "place until it is re-enabled or purged.</p>";

    if (scan_id.empty()) {
        return std::string(kPausedHint) +
               "<div class=\"empty-state\">No scan data yet — click "
               "<strong>Scan fleet</strong> above to query the agents "
               "in your scope for Echo retention state.</div>";
    }

    int64_t now = now_epoch();

    // sre OBS-1: surface retention-paused fleet posture as a gauge per
    // source so SREs can alert on "process retention is paused on N
    // devices" trends. We compute per-source counts here from the
    // already-iterated row set, clearing the gauge family first so an
    // operator's narrowed-by-visibility view doesn't leave stale values
    // when their group composition shrinks.
    //
    // A scan whose response read was cut by the row / byte cap has dropped whole
    // responses, so its row set UNDER-counts (it can read 0 with paused sources
    // present on the dropped agents). Overwriting the gauge from it would publish
    // that under-count as fleet posture, so a cut scan leaves the last good value
    // in place (stale beats wrong; the page's own banner carries the cut signal).
    if (metrics_ && !scan.result_truncated_by_cap) {
        std::unordered_map<std::string, int64_t> per_source_counts{
            {"process", 0}, {"tcp", 0}, {"service", 0}, {"user", 0}};
        for (const auto& r : rows) {
            ++per_source_counts[r.source];
        }
        for (const auto& [src, count] : per_source_counts) {
            metrics_->gauge("yuzu_echo_retention_paused_devices",
                            {{"source", src}})
                .set(static_cast<double>(count));
        }
    }

    // Header showing scan provenance and an honest "responded N of M" count.
    // Includes the in-scope filter so the operator understands the
    // visibility-bounded view.
    std::string html;
    html.reserve(2048);
    html += "<div class=\"echo-meta\">";
    html += std::format(
        "Scan <code>{}</code> &middot; dispatched to <strong>{}</strong> "
        "agent{} in your scope {} &middot; <strong>{}</strong> in-scope "
        "responded &middot; <strong>{}</strong> have all sources collecting "
        "normally{}",
        html_escape(scan_id),
        scan_count, scan_count == 1 ? "" : "s",
        format_age(scan_at, now),
        agents_responded,
        agents_with_no_paused_sources,
        // A cut read drops whole responses, so these counts describe only the
        // responses that were read.
        scan.result_truncated_by_cap
            ? " <em>in the responses read (partial result, see below)</em>"
            : "");
    if (agents_filtered_out_of_scope > 0) {
        html += std::format(" &middot; <strong>{}</strong> out-of-scope "
                            "agent{} dropped",
                            agents_filtered_out_of_scope,
                            agents_filtered_out_of_scope == 1 ? "" : "s");
    }
    html += "</div>";
    html += kPausedHint;
    if (scan.result_truncated_by_cap) {
        // A cut read drops whole responses, which reads as agents that never answered, i.e. as
        // "collecting normally". Say the picture is partial (#4644, row 6a).
        html += "<div class=\"result-degrade-banner\" data-result-truncated=\"true\">"
                "<b>Partial result.</b> The scan's response read reached its "
                "10,000-row / 50 MiB cap, so some agents' responses are missing "
                "below. This is <b>not</b> confirmation that every collector is "
                "running normally.</div>";
    }

    if (rows.empty()) {
        // Distinguish "scan still in progress" from "scan complete and clean"
        // from "the store couldn't be read" — conflating the last with either
        // of the first two tells the operator every collector is fine (or
        // just slow) when the truth is the read failed.
        if (scan.result_truncated_by_cap) {
            // The cut persists across Refresh (the read is capped the same way each
            // time), so neither "still in progress" nor "all clear" is true: say the
            // page cannot tell, and what to do.
            html += "<div class=\"empty-state result-degrade-banner\">"
                    "<b>No paused sources in the partial result.</b> The response "
                    "read was cut at its cap, so this page cannot tell whether "
                    "paused sources exist on the agents whose responses were "
                    "dropped. This is <b>not</b> confirmation that every "
                    "collector is running normally, and Refresh will not change "
                    "it. Narrow the scan to a smaller management group and "
                    "scan again."
                    "</div>";
        } else if (store_degraded) {
            html += "<div class=\"empty-state result-degrade-banner\">"
                    "<b>Retention state unavailable.</b> The response store "
                    "could not be read (Postgres pool/query degraded). This is "
                    "<b>not</b> confirmation every collector is running — "
                    "retry shortly."
                    "</div>";
        } else if (agents_responded < scan_count) {
            html += "<div class=\"empty-state\">"
                    "<strong>No paused sources detected yet.</strong> The "
                    "scan is still in progress — click "
                    "<strong>Refresh</strong> in a moment for more responses."
                    "</div>";
        } else {
            html += "<div class=\"empty-state\">"
                    "<strong>No paused sources detected</strong> &mdash; all "
                    "agents in your scope responded and every collector is "
                    "running normally."
                    "</div>";
        }
        return html;
    }

    // Sort: value-error rows first (they need operator attention), then
    // paused-longest-first, then by agent display name. #558 — an unknown
    // paused_at (0) here means the agent reported the source disabled but never
    // wrote a paused_at (a pre-v0.12.0 agent), i.e. it has been paused at least
    // since that build — it is OLDER than any known-timestamp transition, not
    // newer. The previous `0 ? INT64_MAX` sank these longest-paused sources to
    // the BOTTOM, inverting operator intent; sort 0 as the smallest (oldest)
    // instead so they rank at the top.
    std::sort(rows.begin(), rows.end(),
              [](const EchoPausedSourceRow& a, const EchoPausedSourceRow& b) {
                  if (a.value_error != b.value_error)
                      return a.value_error; // errors float to the top
                  if (a.paused_at != b.paused_at)
                      return a.paused_at < b.paused_at; // smaller (incl. 0) = older = first
                  return a.agent_display < b.agent_display;
              });

    html += "<table>";
    html += "<thead><tr>"
            "<th>Device</th>"
            "<th>Source</th>"
            "<th>Paused since</th>"
            "<th>Paused for</th>"
            "<th class=\"r\">Hourly rows</th>"
            "<th>Oldest hourly bucket</th>"
            "<th></th>"
            "</tr></thead><tbody>";

    for (const auto& r : rows) {
        html += "<tr>";
        html += "<td>" + html_escape(r.agent_display) + "</td>";
        // #560 — a value-error source carries a badge in the source column so
        // an operator sees that the agent reported a non-canonical enabled value
        // (corruption / tampering / pre-tri-state agent) instead of the source
        // being silently absent from the list.
        if (r.value_error) {
            html += "<td><span class=\"badge badge-warning\">" + html_escape(r.source) +
                    "</span> <span class=\"badge badge-danger\" title=\"agent reported "
                    "&#39;" + html_escape(r.enabled_raw) +
                    "&#39; for this source's enabled flag — expected true/false; check the "
                    "agent's echo.db\">value error</span></td>";
        } else {
            html += "<td><span class=\"badge badge-warning\">" + html_escape(r.source) + "</span></td>";
        }
        // #558 — an agent that reported the source disabled but no paused_at
        // (paused_at == 0) is a pre-v0.12.0 agent that lacks the field. Render an
        // explicit "schema-older-than-server" badge instead of a bare em-dash, so
        // the operator knows the row needs the agent upgraded rather than reading
        // "—" as "unknown / not paused".
        if (r.value_error) {
            html += "<td colspan=\"2\"><span class=\"echo-tree-mute\">reported <code>" +
                    html_escape(r.enabled_raw) + "</code></span></td>";
        } else if (r.paused_at == 0) {
            html += "<td colspan=\"2\"><span class=\"badge badge-warning\" title=\"this agent "
                    "predates the paused-since field (v0.12.0); upgrade the agent to record the "
                    "transition time\">schema older than server</span></td>";
        } else {
            html += "<td>" + format_utc(r.paused_at) + "</td>";
            html += "<td>" + format_age(r.paused_at, now) + "</td>";
        }
        html += "<td class=\"r\">";
        if (r.hourly_rows < 0) {
            html += "<span class=\"echo-tree-mute\">—</span>";
        } else {
            html += std::format("{}", r.hourly_rows);
        }
        html += "</td>";
        html += "<td>" + format_age(r.oldest_ts, now) + "</td>";
        // Re-enable button: HTMX POST with the device_id + source as form
        // values, swap=delete on the closest tr so the row drops
        // optimistically on success. The next operator-triggered Refresh
        // will reconcile against a fresh echo.status if the agent failed
        // to apply the configure for any reason.
        //
        // hx-vals carries JSON inside an HTML attribute. JSON-escape FIRST
        // (so `"` becomes `\"`) then HTML-escape the result (the browser
        // un-HTML-escapes attribute values *before* HTMX's JSON parser
        // sees them). Skipping the JSON-escape pass here was the Gate 2
        // sec-M3 finding — a malicious agent registering with a `device_id`
        // containing `"` could close the JSON string and inject keys.
        // Effective-permission gating (governance LOW): the POST routes stay
        // authoritative, but only render an action the viewer can actually use —
        // Re-enable needs Execution:Execute, Purge needs the higher Infrastructure:
        // Delete. A read-only / Execute-only operator sees no destructive button.
        html += "<td class=\"r\">";
        if (can_execute) {
            html += std::format(
                "<button class=\"btn-secondary btn-sm\" "
                "hx-post=\"/fragments/echo/retention-paused/reenable\" "
                "hx-vals='{{\"device_id\":\"{}\",\"source\":\"{}\"}}' "
                "hx-target=\"closest tr\" hx-swap=\"delete\" "
                "hx-confirm=\"Re-enable {} collector on {}?\">"
                "Re-enable"
                "</button> ",
                html_escape(json_escape(r.agent_id)), html_escape(json_escape(r.source)),
                html_escape(r.source), html_escape(r.agent_display));
        }
        if (can_delete) {
            // Purge is destructive: a typed-hostname confirm (echoPurgeConfirm, a
            // native prompt) gates it — no hx-confirm. Data via HTML-escaped
            // data-* attrs (read by the JS), never interpolated into script.
            html += std::format(
                "<button class=\"btn-danger btn-sm\" "
                "data-device=\"{}\" data-host=\"{}\" data-source=\"{}\" "
                "onclick=\"echoPurgeConfirm(this)\" "
                "title=\"Permanently delete this source's stored data (source stays "
                "paused)\">"
                "Purge data"
                "</button>",
                html_escape(r.agent_id), html_escape(r.agent_display), html_escape(r.source));
        }
        if (!can_execute && !can_delete) {
            html += "<span class=\"echo-row-note\">&mdash;</span>";
        }
        html += "</td>";
        html += "</tr>";
    }
    html += "</tbody></table>";

    if (agents_responded < scan_count) {
        html += std::format(
            "<div class=\"echo-meta\">"
            "{} of {} agent{} still pending — click "
            "<strong>Refresh</strong> to pick up additional responses.</div>",
            scan_count - agents_responded, scan_count,
            scan_count == 1 ? "" : "s");
    }

    return html;
}

} // namespace yuzu::server
