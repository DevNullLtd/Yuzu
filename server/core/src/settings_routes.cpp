/// @file settings_routes.cpp
/// Settings page HTMX routes, fragment renderers, and YAML helpers.
/// Extracted from server.cpp — Phase 1 of the god-object decomposition.

#include "settings_routes.hpp"
#include "collection_settings_orphan_owner.hpp" // #7274: reap a deleted group's collection settings
#include "request_credential_pin.hpp" // request_pin::admits: one credential per request (#7815)
#include "query_int_parse.hpp" // parse_query_int / strict_stoi / strict_stoll (#4644)

#include "cert_upload_files.hpp"
#include "ota_signature_sidecar.hpp"
#include "rest_a4_envelope_http.hpp" // detail::a4_error
#include "rollout_pct_reject.hpp" // the shared malformed-rollout_pct 400 + toast

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <format>

#include "access_tokens_render.hpp" // revoke_detail_from / committed_revoke_detail (shared with the Access tokens panel)
#include "access_review_model.hpp" // Periodic Access Reviews (SOC 2 CC6.2) — pure read-model
#include "access_review_store.hpp" // Periodic Access Reviews — campaign persistence
#include "engine_store_error_class.hpp" // classify_engine_store_error (token issuance refusals)
#include "enrolment_render.hpp" // enrolment token / pending / auto-approve fragment markup (pure)
#include "compliance_fragments.hpp" // pure renderer for the tag-compliance table
#include "config_secret_keys.hpp" // is_exactly_redaction_placeholder in the OIDC handler
#include "dex_alert_router.hpp" // F1: parse_routed_types / routed_types_to_json
#include "dex_blast_radius.hpp" // F1: BlastRadiusConfig defaults for the threshold form
#include "deprovision_revoke.hpp" // ADR-2001 §§1,3: dashboard user DELETE revoke seam
#include "dex_routes.hpp"       // F1: dex_signal_groups / dex_signal_label
#include "directory_sync.hpp"   // access-review read-model optional email enrichment
#include "http_route_sink.hpp"
#include "integrations_render.hpp" // MCP + Gateway panel markup and the MCP form parser
#include <yuzu/log_token.hpp> // log_key_token: CWE-117 neutralisation (#4068 store-error lines)
#include "json_extract.hpp" // #2557: shared extract_json_string (was an anonymous-namespace copy)
#include "mcp_policy.hpp"
#include "on_behalf_guard.hpp" // onbehalf::sanitize_for_log (enrol-confirm stamp log)
#include "oidc_writer_gate.hpp" // writer priority for the OIDC lock (#5692 UP-13)
#include "sso_boot_guard.hpp" // oidc_config_complete + publish_oidc_provider_gauges (#4160)
#include "rbac_admin_predicate.hpp" // is_self_target — shared #397/#403 self-target comparison
#include "rbac_store.hpp"       // access-review read-model direct-grant reads
#include "rbac_text.hpp"        // rbac_text_is_clean: the shared clean-text predicate
#include "session_store.hpp" // LocalMfaProof: the enrolment's verified {generation, instant} (#6079)
#include "step_up_gate.hpp" // StepUpVerdict / render_step_up_refusal: the unwired factor-credential gate (#6079)
#include "tag_store.hpp" // F2a PR3: TagStore::validate_key for the cohort export key
#include "mfa_disable_owner.hpp" // #6079 PR 2c: MfaDisableRequest/Result (the Settings disable)
#include "mfa_qr.hpp"
#include "password_policy.hpp" // #5342 — the ONE local password length policy
#include "plugin_signing_helpers.hpp"
#include "rest_a4_envelope.hpp"      // #4028 — detail::error_json_a4 for the settings read-twins
#include "audited_write.hpp"          // detail::audit_attempted — audit-first settings.mcp
#include "mgmt_group_delete_key.hpp"  // mgmt_group_delete_audit_key (management-group delete)
#include "mgmt_group_cascade_rows.hpp" // the rows that record the grants a group delete removed
#include "mgmt_group_error.hpp"       // mgmt_group_error_is_store_fault (management-group create)
#include "mgmt_group_limits.hpp"      // name / parent id bounds and the clean-text rule
#include "auth_routes.hpp"           // AuthRoutes::extract_session_cookie (enrol-confirm proof stamp)
#include "rest_a4_envelope_http.hpp" // #4028 — detail::a4_error/ensure_correlation_id
#include "rest_audit.hpp"            // #4028 — detail::emit_behavioral_audit (fail-closed REST reads)
#include "settings_model.hpp"        // #4028 — shared REST/fragment read-twin builders
#include "settings_security_render.hpp" // Security page: pure SSO / 2FA / HTTPS / mTLS renderers
#include "mfa_entropy_signal.hpp" // #6995 — the MFA CSPRNG-failure counter (not a store outage)
#include "web_utils.hpp"
#include <yuzu/server/server.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/scim_store.hpp> // ScimStore::is_open (deprovision resolver, ADR-2001)
#include <yuzu/server/auth.hpp>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cctype>
#include <limits>
#include <mutex>
#include <random>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// httplib compat: v0.18+ moved file upload helpers to req.form (MultipartFormData).
#if __has_include(<httplib.h>)
namespace yuzu::settings_detail {
template <typename T, typename = void> struct has_form_member : std::false_type {};
template <typename T>
struct has_form_member<T, std::void_t<decltype(std::declval<T>().form)>> : std::true_type {};
} // namespace yuzu::settings_detail
template <typename Req> bool settings_req_has_file(const Req& req, const std::string& name) {
    if constexpr (yuzu::settings_detail::has_form_member<Req>::value)
        return req.form.has_file(name);
    else
        return req.has_file(name);
}
template <typename Req> auto settings_req_get_file(const Req& req, const std::string& name) {
    if constexpr (yuzu::settings_detail::has_form_member<Req>::value)
        return req.form.get_file(name);
    else
        return req.get_file_value(name);
}
#define SETTINGS_REQ_HAS_FILE(req, name) settings_req_has_file(req, name)
#define SETTINGS_REQ_GET_FILE(req, name) settings_req_get_file(req, name)
#endif

// Settings page HTML template (defined in settings_ui.cpp).
extern const char* const kSettingsHtml;
extern const char* const kSettingsDataHtml; // settings_data_ui.cpp (SYS-4)
// Security and sign-in page template (defined in settings_security_ui.cpp).
extern const char* const kSettingsSecurityHtml;

// GatewayUpstreamServiceImpl and AgentRegistry are inner classes of server.cpp.
// We use callbacks (AgentsJsonFn, GatewaySessionCountFn) to avoid depending on
// their incomplete types.

namespace yuzu::server {

// Shared DEX sub-nav (defined in dex_routes.cpp; the same declaration dex_perf_ui.cpp,
// dex_app_perf_ui.cpp and network_ui.cpp carry). N2 renders it around the Alerts form.
std::string dex_subnav(const std::string& active, int window_days);

// ── Anonymous namespace: YAML helpers and JSON extraction ────────────────────

namespace {

// governance round (arch-S1) — percent-encode a URL query-PARAMETER VALUE
// (RFC 3986 unreserved set — alnum, `-`, `_`, `.`, `~` pass through
// unchanged; everything else, including `#`, `&`, `%`, `+`, and space, is
// percent-escaped). Distinct from `html_escape`: `html_escape` neutralises
// HTML metacharacters for BODY text and does NOT touch `#`, so a value
// containing `#` (e.g. the durable SSO principal `oidc:<iss>#<sub>`,
// #1852) embedded via `html_escape` alone into an
// `hx-delete="...?username=" + html_escape(v)` attribute is silently
// truncated by the browser, which treats the un-encoded `#` as a URL
// fragment separator — the server then receives a truncated query value
// with no error signal. Use `url_encode` for the query-parameter VALUE and
// reserve `html_escape` for the surrounding HTML-attribute quoting / any
// body-text rendering of the same value. Mirrors the identical helper
// already local to device_ui.cpp / dex_routes.cpp / inventory_ui.cpp et al.
// (deliberately per-file, not centralised in web_utils.hpp — several of
// those files declare the same name in their own anonymous namespace, so a
// namespace-scope version there is ambiguous against unqualified lookup).
std::string url_encode(const std::string& s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[c >> 4];
            out += kHex[c & 0x0F];
        }
    }
    return out;
}

// A refused MFA step-up on an htmx form: `step_up_fn_` (or, on the two factor-credential routes,
// their own gate) has already written the refusal (a 401/403/503 A4 envelope). htmx swaps no
// 4xx/5xx body, so without a toast the button looks dead. Show the
// envelope's own `error.message` (never its `remediation`, which names API-caller steps such as a
// token or a POST route, not something the form can do); fall back to a fixed message if the body is not an envelope.
// An in-handler refusal (require_mfa_step_up) already toasts on an htmx request via
// render_step_up_refusal; Response::set_header appends to a multimap, so a second HX-Trigger here
// would put two lines on the wire. Do nothing when one is already set.
void toast_step_up_refusal(httplib::Response& res) {
    if (res.has_header("HX-Trigger"))
        return;
    std::string message = "MFA step-up required";
    try {
        const auto body = nlohmann::json::parse(res.body, nullptr, false);
        if (body.is_object() && body.contains("error") && body["error"].is_object() &&
            body["error"].contains("message") && body["error"]["message"].is_string())
            message = body["error"]["message"].get<std::string>();
    } catch (...) {
        // keep the fixed message
    }
    const nlohmann::json toast = {{"showToast", {{"message", message}, {"level", "error"}}}};
    res.set_header("HX-Trigger", toast.dump());
}

// #6079: the two factor-credential routes have no gate wired (a construction fault, never a
// production shape): answer the step-up gate's own unwired 503 and mutate nothing, so a missing
// closure can only deny, never leave the route ungated.
void refuse_factor_credential_gate_unwired(const httplib::Request& req, httplib::Response& res,
                                           const auth::Session& session, std::string_view label) {
    spdlog::error("settings: no factor-credential gate wired; failing closed ({})", label);
    StepUpVerdict v;
    v.decision = StepUpDecision::kUnwired;
    v.user = session.username;
    render_step_up_refusal(req, res, v, StepUpSurface::kRest);
    toast_step_up_refusal(res);
}

// #6079: the gate hands back an admission only for a local interactive session, so a
// non-local one here is a gate defect, never a production shape. Re-check it where the
// admission is consumed (the generation it carries is only meaningful for a local account)
// and answer the gate's own 403, mutating nothing.
void refuse_factor_credential_not_local(const httplib::Request& req, httplib::Response& res,
                                        const auth::Session& session, std::string_view label) {
    spdlog::error("settings: factor-credential admission is not local; failing closed ({})", label);
    StepUpVerdict v;
    v.decision = StepUpDecision::kFactorCredentialNonLocal;
    v.reason = "factor_credential_requires_local_session";
    v.user = session.username;
    render_step_up_refusal(req, res, v, StepUpSurface::kRest);
    toast_step_up_refusal(res);
}

// True when a Content-Type header names application/json (any parameters, any case).
bool is_json_content_type(std::string_view value) {
    constexpr std::string_view kJson = "application/json";
    if (value.size() < kJson.size())
        return false;
    for (std::size_t i = 0; i < kJson.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(value[i])) != kJson[i])
            return false;
    return value.size() == kJson.size() || value[kJson.size()] == ';' ||
           value[kJson.size()] == ' ';
}

// #4966: the ONE dashboard answer to a last-Administrator refusal (delete AND demote): 409 with
// the A4 envelope, the HX-Trigger toast, and the `transport="dashboard"` refusal counter. `message`
// is always a code-authored constant (never caller bytes), so it is safe in the hand-built toast
// JSON, which follows this file's `{"showToast":{"message":...,"level":...}}` idiom. The caller
// writes its own audit row (the detail differs between the early and the late delete refusal).
void respond_last_administrator_refused(httplib::Response& res, yuzu::MetricsRegistry* metrics,
                                        std::string_view message) {
    if (metrics) {
        metrics
            ->counter("yuzu_server_rbac_last_admin_guard_refused_total",
                      {{"transport", "dashboard"}})
            .increment();
    }
    res.status = 409;
    res.set_header("HX-Trigger", R"({"showToast":{"message":")" + std::string(message) +
                                     R"(","level":"error"}})");
    res.set_content(detail::a4_error(res, message), "application/json");
}

// #4966: the retryable store-fault answer of the guarded DELETE: 503 with `Retry-After: 2` and a
// matching `retry_after_ms`, like the token-revoke route's store-fault arm. #4068: also the answer
// to a failed READ before any write (the create-user duplicate check and the role-change
// current-role read), where nothing has changed. The role WRITES use `respond_committed_no_retry`
// instead (a store failure there may have committed).
void respond_lifecycle_store_unavailable(httplib::Response& res, std::string_view message) {
    res.status = 503;
    res.set_header("Retry-After", "2");
    res.set_header("HX-Trigger", R"({"showToast":{"message":")" + std::string(message) +
                                     R"(","level":"error"}})");
    res.set_content(detail::a4_error(res, message, {.retry_after_ms = 2000}),
                    "application/json");
}

// #4966: the answer for "the change COMMITTED but the durable session wipe failed" AND for the
// role route's indeterminate StoreFailure (the commit may have been acknowledged-lost and the
// failure path's wipe may have failed). A plain 503 with NO retry hint (no `Retry-After`, no
// `retry_after_ms`): a repeat of the role POST finds the role already set and answers 200 "Role
// unchanged" WITHOUT redoing the wipe, so telling a client to retry would promise a convergence
// the route does not provide. The operator finishes it by revoking the user's sessions.
void respond_committed_no_retry(httplib::Response& res, std::string_view message) {
    res.status = 503;
    res.set_header("HX-Trigger", R"({"showToast":{"message":")" + std::string(message) +
                                     R"(","level":"error"}})");
    res.set_content(detail::a4_error(res, message), "application/json");
}

std::string highlight_yaml_value(const std::string& val) {
    if (val.empty())
        return {};
    auto trimmed = val;
    auto sp = trimmed.find_first_not_of(' ');
    if (sp == std::string::npos)
        return html_escape(val);
    trimmed = trimmed.substr(sp);

    // Booleans
    if (trimmed == "true" || trimmed == "false" || trimmed == "True" || trimmed == "False")
        return "<span class=\"yb\">" + html_escape(val) + "</span>";
    // Numbers
    bool is_number = !trimmed.empty();
    for (char c : trimmed) {
        if (c != '-' && c != '.' && (c < '0' || c > '9')) {
            is_number = false;
            break;
        }
    }
    if (is_number && !trimmed.empty())
        return "<span class=\"yn\">" + html_escape(val) + "</span>";
    // String value (quoted or bare)
    return "<span class=\"yv\">" + html_escape(val) + "</span>";
}

std::string highlight_yaml_kv(const std::string& line) {
    std::size_t i = 0;
    while (i < line.size() && line[i] == ' ')
        ++i;
    auto key_start = i;
    while (i < line.size() && (std::isalnum(static_cast<unsigned char>(line[i])) ||
                               line[i] == '_' || line[i] == '-' || line[i] == '.'))
        ++i;
    if (i >= line.size() || line[i] != ':' || i == key_start)
        return html_escape(line);

    auto indent = line.substr(0, key_start);
    auto key = line.substr(key_start, i - key_start);
    auto rest = line.substr(i + 1);

    bool is_schema = (key == "apiVersion" || key == "kind");
    std::string key_cls = is_schema ? "ya" : "yk";

    return html_escape(indent) + "<span class=\"" + key_cls + "\">" + html_escape(key) +
           "</span>:" + highlight_yaml_value(rest);
}

[[maybe_unused]] std::string highlight_yaml(std::string_view source) {
    std::string result;
    result.reserve(source.size() * 2);
    int line_num = 1;

    std::size_t pos = 0;
    while (pos <= source.size()) {
        auto nl = source.find('\n', pos);
        std::string line;
        if (nl == std::string_view::npos) {
            line = std::string(source.substr(pos));
            pos = source.size() + 1;
        } else {
            line = std::string(source.substr(pos, nl - pos));
            pos = nl + 1;
        }

        result += "<div class=\"yl\"><span class=\"ln\">" + std::to_string(line_num++) + "</span>";

        auto trimmed_start = line.find_first_not_of(' ');
        if (trimmed_start == std::string::npos) {
            result += "&nbsp;";
        } else if (line[trimmed_start] == '#') {
            result += "<span class=\"yc\">" + html_escape(line) + "</span>";
        } else if (line == "---" || line == "...") {
            result += "<span class=\"yd\">" + html_escape(line) + "</span>";
        } else if (line[trimmed_start] == '-' && trimmed_start + 1 < line.size() &&
                   line[trimmed_start + 1] == ' ') {
            auto indent = line.substr(0, trimmed_start);
            auto after_dash = line.substr(trimmed_start + 2);
            result += html_escape(indent) + "<span class=\"yd\">-</span> ";
            if (after_dash.find(':') != std::string::npos)
                result += highlight_yaml_kv(after_dash);
            else
                result += highlight_yaml_value(after_dash);
        } else if (line.find(':') != std::string::npos) {
            result += highlight_yaml_kv(line);
        } else {
            result += html_escape(line);
        }

        result += "</div>";
    }
    return result;
}

[[maybe_unused]] std::vector<std::string> validate_yaml_source(const std::string& yaml_source) {
    std::vector<std::string> errors;
    if (yaml_source.empty())
        errors.push_back("YAML source is empty");
    if (yaml_source.find("apiVersion:") == std::string::npos)
        errors.push_back("Missing apiVersion field");
    if (yaml_source.find("kind:") == std::string::npos)
        errors.push_back("Missing kind field");
    if (yaml_source.find("plugin:") == std::string::npos)
        errors.push_back("Missing spec.plugin field");
    if (yaml_source.find("action:") == std::string::npos)
        errors.push_back("Missing spec.action field");
    return errors;
}

// extract_json_string moved to json_extract.hpp (#2557) — SettingsRoutes
// lives in namespace yuzu::server, so this unqualified name still resolves.

// One OPTIONAL number of the batch enrollment-token body (#4644): `out` keeps its default when
// the key is absent or an EMPTY string (the documented "empty or omitted" default). A JSON
// integer and a numeric string are both accepted (the shipped curl example sends numbers,
// scripts/ci/qa-stack.sh and the form-style callers send strings); a float, bool, null, array,
// object, a non-numeric string and anything outside the `int` range throw std::invalid_argument
// (the caller's single `invalid_numeric_parameter` branch). Before this, a JSON number was
// silently ignored, so the documented example minted single-use tokens that never expire.
void read_enrollment_int(const nlohmann::json& body, const char* key, int& out) {
    if (!body.contains(key))
        return;
    const auto& v = body[key];
    if (v.is_string()) {
        const auto s = v.get<std::string>();
        if (!s.empty())
            out = yuzu::server::strict_stoi(s);
        return;
    }
    const auto wide = yuzu::server::read_json_int_strict(body, key, 0);
    if (!wide || *wide < std::numeric_limits<int>::min() || *wide > std::numeric_limits<int>::max())
        throw std::invalid_argument("not an integer");
    out = static_cast<int>(*wide);
}

// #4028 — success-envelope wrapper matching rest_api_v1.cpp's ok_json() wire
// shape ({"data":...,"meta":{"api_version":"v1"}}) exactly. ok_json() itself
// is TU-local to rest_api_v1.cpp (declared in its own anonymous namespace,
// not a shared header), so this file — which already builds every response
// via nlohmann::json rather than rest_api_v1.cpp's local JObj/JArr string
// builders (see the existing /api/v1/agent/plugin-policy handler below) —
// gets its own copy of the same shape rather than reaching across TUs.
nlohmann::json settings_ok_envelope(nlohmann::json data) {
    nlohmann::json out;
    out["data"] = std::move(data);
    out["meta"] = {{"api_version", "v1"}};
    return out;
}

/// The server-config builder input shared by the fragment and its REST twin: the fixed
/// sign-in lifetime is `AuthManager::kSessionDuration`, passed in so settings_model.hpp
/// stays free of the auth dependency (main.cpp derives its warn threshold the same way).
nlohmann::json server_config_view(const Config& cfg) {
    return settings_model::build_server_config_settings(
        cfg, std::chrono::duration_cast<std::chrono::seconds>(auth::AuthManager::kSessionDuration)
                 .count());
}

} // anonymous namespace

// ── Fragment renderers ──────────────────────────────────────────────────────

std::string SettingsRoutes::render_server_config_fragment() {
    // #4028 — shared builder (settings_model.hpp); the REST twin
    // GET /api/v1/settings/server-config formats the SAME JSON as its
    // response body instead of re-deriving these fields from cfg_.
    const auto v = server_config_view(*cfg_);

    std::string html;

    html += "<table class=\"user-table\">"
            "<thead><tr><th>Setting</th><th>Value</th></tr></thead>"
            "<tbody>";

    html += "<tr><td>Agent gRPC Address</td><td><code>" +
            html_escape(v.at("agent_grpc_address").get<std::string>()) + "</code></td></tr>";
    html += "<tr><td>Management gRPC Address</td><td><code>" +
            html_escape(v.at("management_grpc_address").get<std::string>()) + "</code></td></tr>";
    html += "<tr><td>Web UI Address</td><td><code>" +
            html_escape(v.at("web_address").get<std::string>()) + "</code></td></tr>";
    html += "<tr><td>Web UI Port</td><td><code>" + std::to_string(v.at("web_port").get<int>()) +
            "</code></td></tr>";

    // This is the AGENT heartbeat window (agents silent for longer are dropped), not the
    // dashboard sign-in expiry; the two rows after it are the sign-in limits.
    html += "<tr><td>Agent heartbeat timeout</td><td><code>" +
            std::to_string(v.at("session_timeout_seconds").get<std::int64_t>()) +
            "s</code></td></tr>";
    {
        const auto idle = v.at("session_inactivity_seconds").get<std::int64_t>();
        html += "<tr><td>Console idle timeout</td><td>" +
                (idle > 0 ? "<code>" + std::to_string(idle) + "s</code>"
                          : std::string("Off")) +
                "</td></tr>";
    }
    html += "<tr><td>Console session lifetime</td><td><code>" +
            std::to_string(v.at("session_absolute_lifetime_seconds").get<std::int64_t>()) +
            "s</code></td></tr>";
    html += "<tr><td>Max Agents (deprecated, no effect)</td><td><code>" +
            std::to_string(v.at("max_agents").get<std::int64_t>()) + "</code></td></tr>";

    std::string auth_path = v.at("auth_config_path").get<std::string>();
    std::string auth_path_str =
        auth_path.empty() ? std::string("(default)") : html_escape(auth_path);
    html += "<tr><td>Auth Config Path</td><td><span class=\"file-name\">" + auth_path_str +
            "</span></td></tr>";

    html += "<tr><td>API Rate Limit</td><td><code>" +
            std::to_string(v.at("rate_limit_per_ip").get<int>()) + "</code> req/s per IP</td></tr>";
    html += "<tr><td>Login Rate Limit</td><td><code>" +
            std::to_string(v.at("login_rate_limit_per_ip").get<int>()) +
            "</code> req/s per IP</td></tr>";

    // Agent OTA pull bounds (#913 / #911). Read-only, like every row here.
    html += "<tr><td>OTA Concurrency (per peer)</td><td><code>" +
            std::to_string(v.at("ota_max_concurrent_per_peer").get<int>()) +
            "</code> parallel downloads</td></tr>";
    // Format the two doubles to one decimal place: std::to_string renders a
    // double as "1.000000", which is the only row on this fragment that does not
    // read like a configured value.
    {
        char rate_buf[64];
        std::snprintf(rate_buf, sizeof(rate_buf), "%.1f",
                      v.at("ota_rate_refill_per_min").get<double>());
        char burst_buf[64];
        std::snprintf(burst_buf, sizeof(burst_buf), "%.1f", v.at("ota_rate_capacity").get<double>());
        html += std::string("<tr><td>OTA Rate (per peer)</td><td><code>") + rate_buf +
                "</code>/min, burst <code>" + burst_buf + "</code></td></tr>";
    }
    html += "<tr><td>OTA Transfers (server-wide)</td><td><code>" +
            std::to_string(v.at("ota_max_concurrent_total").get<int>()) +
            "</code> concurrent</td></tr>";
    html += "<tr><td>OTA Peer Map Cap</td><td><code>" +
            std::to_string(v.at("ota_max_peers_tracked").get<int>()) + "</code> keys</td></tr>";
    html += "<tr><td>OTA Transfer Deadline</td><td><code>" +
            std::to_string(v.at("ota_transfer_deadline_secs").get<int>()) +
            "</code> s (chunk <code>" +
            std::to_string(v.at("ota_chunk_write_deadline_secs").get<int>()) + "</code> s)</td></tr>";
    html += "<tr><td>gRPC Stream Cap</td><td><code>" +
            std::to_string(v.at("grpc_max_concurrent_streams").get<int>()) +
            "</code> streams/connection, quota <code>" +
            std::to_string(v.at("grpc_max_resource_memory_mb").get<int>()) + "</code> MiB</td></tr>";

    html += "</tbody></table>";
    return html;
}

std::string SettingsRoutes::render_tls_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/tls formats the SAME
    // JSON as its response body instead of re-deriving these fields.
    const auto v = settings_model::build_tls_settings(*cfg_);
    security_render::TlsView view;
    view.enabled = v.at("enabled").get<bool>();
    view.cert_path = v.at("server_cert_path").get<std::string>();
    view.key_path = v.at("server_key_path").get<std::string>();
    view.ca_path = v.at("ca_cert_path").get<std::string>();
    view.insecure_skip_client_verify = v.at("insecure_skip_client_verify").get<bool>();
    view.mgmt_cert_path = v.at("mgmt_server_cert_path").get<std::string>();
    view.mgmt_key_path = v.at("mgmt_server_key_path").get<std::string>();
    view.mgmt_ca_path = v.at("mgmt_ca_cert_path").get<std::string>();
    return security_render::render_tls(view);
}

std::string SettingsRoutes::render_users_fragment(const std::string& current_username) {
    auto users = auth_mgr_->list_users();
    std::string html = "<table class=\"user-table\">"
                       "  <thead><tr><th>Username</th><th>Role</th><th></th></tr></thead>"
                       "  <tbody>";

    if (users.empty()) {
        html += "<tr><td colspan=\"3\" class=\"muted\">No users</td></tr>";
    } else {
        std::size_t row_index = 0;
        for (const auto& u : users) {
            const std::size_t this_row = row_index++;
            auto role_str = auth::role_to_string(u.role);
            auto cls = (u.role == auth::Role::admin) ? "role-admin" : "role-user";
            const bool is_self = !current_username.empty() && u.username == current_username;
            // #1852 — a durable SSO row (`identity_source != "local"`, e.g.
            // an auto-provisioned `oidc:<iss>#<sub>` principal) now appears
            // in this list. Its `username` fails the STRICT
            // `is_valid_username` gate that guards local-account mutation
            // routes (delete, role-change — see auth_db.hpp's
            // `is_valid_principal` doc), so those buttons are suppressed for
            // it below rather than rendering a button that always 400s. (The
            // #5342 password routes, POST /api/v1/users/me/password and
            // POST /api/v1/users/{name}/password, refuse SSO/SCIM accounts
            // too — 409 "not a local account" — so their password buttons
            // are suppressed on such rows as well.) Session-revoke and
            // elevation-eligibility are principal-keyed (`is_valid_principal`)
            // and stay available.
            const bool is_sso = u.identity_source != "local";
            // #5342 — password buttons: own LOCAL row → "Change password"
            // (current/new/confirm → POST /api/v1/users/me/password); any
            // other LOCAL row → "Reset password" (new/confirm → POST
            // /api/v1/users/{name}/password). A SCIM row carries
            // identity_source='scim' (scim_routes.cpp), so `is_sso` covers it;
            // the server's own local-account classification (409 not_local)
            // stays authoritative for any row this view misjudges. The form
            // is a hidden sibling <tr>, keyed by row index (never by the
            // username, so no username reaches an id or a JS string); the
            // username rides only in an html_escape'd data-username attribute
            // read back with getAttribute. Submission is a body-level
            // delegated listener in settings_ui.cpp — no hx-on (CSP).
            const bool pw_button = !is_sso;
            const std::string pw_row_id = "pw-row-" + std::to_string(this_row);
            html += "<tr><td>" + html_escape(u.username);
            if (is_sso) {
                html += " <span class=\"role-badge role-admin\" style=\"margin-left:0.3rem\" "
                        "title=\"Auto-provisioned via SSO (identity_source=" +
                        html_escape(u.identity_source) + ")\">SSO</span>";
            }
            html += "</td>"
                    "<td><span class=\"role-badge " +
                    std::string(cls) + "\">" + html_escape(role_str) +
                    "</span></td>"
                    "<td>";
            if (is_self) {
                // Self-deletion lockout guard (#397/#403): the Remove button
                // is suppressed for the currently authenticated operator's
                // own row so that deleting the sole admin — and thereby
                // locking every user out of the running server — is not a
                // two-click operation in the dashboard. The DELETE handler
                // also rejects self-targeted requests; both halves are load-
                // bearing because the UI guard alone does not stop a hand-
                // crafted HTTP DELETE.
                //
                // Self-revoke is permitted (recoverable — operator just
                // re-authenticates) and routes through `/api/v1/sessions/me`
                // so the audit row records `session.revoke_all.self`.
                html += "<span class=\"current-user-badge hint\" "
                        "style=\"margin-right:0.5rem\" "
                        "title=\"You cannot remove your own account\">"
                        "Current user</span>"
                        "<button class=\"btn btn-secondary\" "
                        "hx-delete=\"/api/v1/sessions/me\" hx-swap=\"none\" "
                        "data-signout-everywhere=\"1\" "
                        "hx-confirm=\"Sign out of every device AND revoke "
                        "every API token you own? You will be redirected to "
                        "the login page; any of your CI/CD or automation "
                        "tokens will need to be re-issued.\""
                        ">Sign out everywhere</button>";
                // The post-request redirect is a body-level
                // `htmx:afterRequest` listener keyed on
                // data-signout-everywhere (settings_ui.cpp): the former
                // `hx-on::after-request` is compiled by htmx with
                // `new Function()`, which the dashboard CSP (no
                // 'unsafe-eval') blocks at runtime — the redirect silently
                // never ran.
                if (pw_button) {
                    html += "<button type=\"button\" class=\"btn btn-secondary\" "
                            "style=\"margin-left:0.3rem\" "
                            "data-pw-toggle=\"" +
                            pw_row_id + "\">Change password</button>";
                }
            } else {
                // governance round (arch-S1) — the query-parameter VALUE
                // must be URL-encoded, not HTML-escaped: `html_escape`
                // leaves `#` untouched, and a durable SSO principal
                // (`oidc:<iss>#<sub>`, #1852) embedded raw here has its
                // `#` treated by the browser as a URL-fragment separator,
                // silently truncating the request the server receives —
                // a no-op "Revoke sessions" click with no visible error.
                // `html_escape` is still applied to the confirm-dialog TEXT
                // below (a body-text rendering, not a URL).
                html += "<button class=\"btn btn-danger\" "
                        "style=\"margin-right:0.3rem\" "
                        "hx-delete=\"/api/v1/sessions?username=" +
                        url_encode(u.username) +
                        "\" "
                        "hx-target=\"#user-section\" hx-swap=\"innerHTML\" "
                        "hx-confirm=\"Force &quot;" +
                        html_escape(u.username) +
                        "&quot; to log in again? Active dashboard sessions "
                        "will end immediately. Their API tokens are NOT revoked.\""
                        ">Revoke sessions</button>";
                // #1852 — the Remove button is suppressed for an SSO row:
                // DELETE /api/settings/users/:username stays gated by the
                // STRICT `is_valid_username` (local-account charset only —
                // see the file header comment on that route), so it would
                // always 400 against an `oidc:<iss>#<sub>` principal. There
                // is no local-delete equivalent for a durable SSO identity
                // yet — its lifecycle is IdP-driven (see `last_seen_at` /
                // docs/auth-architecture.md).
                if (!is_sso) {
                    html += "<button class=\"btn btn-danger\" "
                            "hx-delete=\"/api/settings/users/" +
                            html_escape(u.username) +
                            "\" "
                            "hx-target=\"#user-section\" hx-swap=\"innerHTML\" "
                            "hx-confirm=\"Remove user &quot;" +
                            html_escape(u.username) +
                            "&quot;?\""
                            ">Remove</button>";
                }
                if (pw_button) {
                    html += "<button type=\"button\" class=\"btn btn-secondary\" "
                            "style=\"margin-left:0.3rem\" "
                            "data-pw-toggle=\"" +
                            pw_row_id + "\">Reset password</button>";
                }
            }
            html += "</td></tr>";
            if (pw_button) {
                const std::string esc_user = html_escape(u.username);
                html += "<tr class=\"pw-form-row\" id=\"" + pw_row_id +
                        "\" hidden><td colspan=\"3\">"
                        "<form class=\"add-user-form pw-form\" data-pw-action=\"" +
                        std::string(is_self ? "self" : "reset") + "\" data-username=\"" +
                        esc_user + "\" data-pw-row=\"" + pw_row_id + "\">";
                if (is_self) {
                    // Hidden username field: lets a password manager file
                    // the new credential under the right account.
                    html += "<input type=\"text\" name=\"username\" value=\"" + esc_user +
                            "\" autocomplete=\"username\" hidden readonly>"
                            "<div class=\"mini-field\"><label>Current password</label>"
                            "<input type=\"password\" name=\"current_password\" "
                            "autocomplete=\"current-password\" maxlength=\"1024\" "
                            "required></div>";
                }
                html += "<div class=\"mini-field\"><label>New password <span "
                        "class=\"hint\">"
                        "(12-1024 bytes)</span></label>"
                        "<input type=\"password\" name=\"new_password\" "
                        "autocomplete=\"new-password\" minlength=\"12\" maxlength=\"1024\" "
                        "required></div>"
                        "<div class=\"mini-field\"><label>Confirm new password</label>"
                        "<input type=\"password\" name=\"confirm_password\" "
                        "autocomplete=\"new-password\" minlength=\"12\" maxlength=\"1024\" "
                        "required></div>"
                        "<button class=\"btn btn-primary\" type=\"submit\">" +
                        std::string(is_self ? "Change password" : "Reset password") +
                        "</button>"
                        "<button class=\"btn btn-secondary\" type=\"button\" "
                        "data-pw-toggle=\"" +
                        pw_row_id +
                        "\">Cancel</button>"
                        "</form></td></tr>";
            }
        }
    }

    html += "  </tbody>"
            "</table>"
            "<form class=\"add-user-form\" hx-post=\"/api/settings/users\" "
            "      hx-target=\"#user-section\" hx-swap=\"innerHTML\">"
            "  <div class=\"mini-field\">"
            "    <label>Username</label>"
            "    <input type=\"text\" name=\"username\" placeholder=\"username\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Password <span class=\"hint\">(12-1024 bytes)</span></label>"
            "    <input type=\"password\" name=\"password\" placeholder=\"password\" "
            "           minlength=\"12\" maxlength=\"1024\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Role</label>"
            "    <select name=\"role\">"
            "      <option value=\"user\">User</option>"
            "      <option value=\"admin\">Admin</option>"
            "    </select>"
            "  </div>"
            "  <button class=\"btn btn-primary\" type=\"submit\">Add User</button>"
            "</form>"
            "<div class=\"feedback\" id=\"user-feedback\"></div>";

    return html;
}

/// Does the registry already hold exactly what this upload wrote? The row for the
/// package key must carry the same file name, hash, size, mandatory flag and rollout.
/// Used after a registry write reported failure: a connection lost after the commit
/// looks like a failed write, and the row read back tells the two apart.
///
/// Declared here, not in a header, so the unit test can reach it; it has no other caller.
[[nodiscard]] bool row_carries_upload(const std::vector<UpdatePackage>& rows,
                                      const UpdatePackage& pkg);
bool row_carries_upload(const std::vector<UpdatePackage>& rows, const UpdatePackage& pkg) {
    for (const auto& row : rows) {
        if (row.platform != pkg.platform || row.arch != pkg.arch || row.version != pkg.version)
            continue;
        return row.sha256 == pkg.sha256 && row.filename == pkg.filename &&
               row.mandatory == pkg.mandatory && row.rollout_pct == pkg.rollout_pct &&
               row.file_size == pkg.file_size;
    }
    return false;
}

namespace {
// #5342 Gate 8 (F4): the Settings MFA init/verify refusal when the account's
// password changed during the enrolment (AuthDBError::CredentialChanged).
constexpr const char* kMfaCredentialChangedMsg =
    "Your password changed during enrolment — sign in again";

/// An enrolment secret, or a list that sits next to one, must not be stored by a cache
/// or replayed from history. `Vary: Cookie` keeps a shared cache from crossing operators.
void no_store_private(httplib::Response& res) {
    res.set_header("Cache-Control", "no-store, private");
    res.set_header("Vary", "Cookie");
}

/// `count=N ids=a,b,c` for a bulk enrollment audit row: the count is the size of
/// the RETURNING set (authoritative), the id list is capped so a fleet-wide bulk
/// cannot bloat one audit row.
std::string bulk_audit_detail(const std::vector<std::string>& ids) {
    constexpr std::size_t kMaxListed = 20;
    std::string d = "count=" + std::to_string(ids.size());
    if (!ids.empty()) {
        d += " ids=";
        for (std::size_t i = 0; i < ids.size() && i < kMaxListed; ++i) {
            if (i)
                d += ',';
            d += ids[i];
        }
        if (ids.size() > kMaxListed)
            d += ",...";
    }
    return d;
}

/// One lock for every operation that publishes or unlinks OTA package files, so an
/// upload's backup/restore of a filename cannot interleave with another upload or a
/// delete of the same filename.
std::mutex& ota_package_files_mutex() {
    static std::mutex m;
    return m;
}

/// Keeps the files an OTA upload is about to replace until the registry row is
/// written, so a failed registry write puts the previously published package back
/// instead of leaving the directory without it.
///
/// `preserve(path)` is called for every path the upload may replace or remove,
/// BEFORE the first publish. A present regular file is kept under a unique name in
/// the same directory (`<name>.yuzu_prev_<unique>`): a hard link when the
/// filesystem allows it, otherwise a copy that never overwrites an existing name.
/// The live name is never renamed aside, so it is never absent while the new file
/// is published over it. A name that already exists is retried with a fresh suffix
/// (a bounded number of times). `commit()` deletes the kept copies.
///
/// `rollback()` puts everything back: a path that had a predecessor gets it back
/// (rename over whatever was published there; when the kept name and the live name
/// are still the same file the kept name is just removed), a path that had none is
/// removed. Paths are restored in the reverse order they were kept. It returns
/// whether every path ended as intended; a restore that fails leaves the kept copy
/// in place and logs its name, so a predecessor is never deleted unreplaced, and
/// `restore_failure_text()` names the copies still on disk. The caller calls it
/// explicitly before answering, so the answer can say whether the restore held; the
/// destructor calls it only when neither `commit()` nor `rollback()` ran.
class OtaPredecessorGuard {
public:
    OtaPredecessorGuard() { entries_.reserve(2); }
    OtaPredecessorGuard(const OtaPredecessorGuard&) = delete;
    OtaPredecessorGuard& operator=(const OtaPredecessorGuard&) = delete;
    OtaPredecessorGuard(OtaPredecessorGuard&&) = delete;
    OtaPredecessorGuard& operator=(OtaPredecessorGuard&&) = delete;
    ~OtaPredecessorGuard() {
        if (!settled_)
            (void)rollback();
    }

    /// False when something is at `path` and cannot be kept (not a regular file, an
    /// unreadable status, or neither a link nor a copy could be made). True when
    /// nothing is there or the existing file is now kept. A false return leaves no
    /// entry and no partial kept copy behind.
    [[nodiscard]] bool preserve(const std::filesystem::path& path) {
        constexpr int kMaxAttempts = 8;
        std::error_code ec;
        const auto st = std::filesystem::symlink_status(path, ec);
        if (st.type() == std::filesystem::file_type::not_found) {
            entries_.push_back({path, {}, Predecessor::absent});
            return true;
        }
        if (ec || st.type() != std::filesystem::file_type::regular) {
            spdlog::error("OTA upload: cannot keep the existing {} (not a readable regular file)",
                          path.filename().string());
            return false;
        }

        // The entry exists BEFORE any kept copy does, so an exception between the two
        // cannot leave a copy nothing tracks. Its backup name is set only to a name
        // this call is about to create (and cleared again when that name turned out
        // to be someone else's), so a rollback in that state removes only our own.
        entries_.push_back({path, {}, Predecessor::pending});
        Entry& entry = entries_.back();
        bool links_usable = true;
        for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
            auto backup = path;
            backup += ".yuzu_prev_" + unique_suffix();
            entry.backup = std::move(backup);

            if (links_usable) {
                std::error_code link_ec;
                std::filesystem::create_hard_link(path, entry.backup, link_ec);
                if (!link_ec) {
                    entry.state = Predecessor::kept;
                    return true;
                }
                if (link_ec == std::errc::file_exists) {
                    entry.backup.clear();
                    continue;
                }
                // Links are not available here (another filesystem, a refusal, a link
                // limit): keep a copy instead.
                links_usable = false;
            }

            std::error_code time_ec;
            const auto mtime = std::filesystem::last_write_time(path, time_ec);
            std::error_code copy_ec;
            std::filesystem::copy_file(path, entry.backup, std::filesystem::copy_options::none,
                                       copy_ec);
            if (!copy_ec) {
                // A copy gets a new modification time; the binary/signature pair is
                // judged by those times, so the copy carries the original's.
                if (!time_ec) {
                    std::error_code set_ec;
                    std::filesystem::last_write_time(entry.backup, mtime, set_ec);
                    if (set_ec)
                        spdlog::warn("OTA upload: could not carry the modification time to the "
                                     "kept copy of {}: {}",
                                     path.filename().string(), set_ec.message());
                }
                entry.state = Predecessor::kept;
                return true;
            }
            if (copy_ec == std::errc::file_exists) {
                entry.backup.clear();
                continue;
            }
            spdlog::error("OTA upload: cannot keep the existing {}: {}", path.filename().string(),
                          copy_ec.message());
            break;
        }

        // Failed: drop a partial copy of ours (the name is cleared whenever it was
        // not ours) and forget the entry, so the live file is untouched and untracked.
        if (!entry.backup.empty()) {
            std::error_code rm_ec;
            std::filesystem::remove(entry.backup, rm_ec);
        }
        entries_.pop_back();
        return false;
    }

    /// The new files stay; the kept copies are deleted. A copy that cannot be
    /// deleted is logged by name and left, and the rest are still deleted.
    void commit() noexcept {
        settled_ = true;
        for (const auto& e : entries_) {
            if (e.state != Predecessor::kept)
                continue;
            std::error_code ec;
            std::filesystem::remove(e.backup, ec);
            if (ec)
                log_kept_copy_left(e.backup, ec);
        }
    }

    /// True when every path was put back (or removed) as intended. Safe to call more
    /// than once: later calls return the first result without touching the disk.
    [[nodiscard]] bool rollback() noexcept {
        if (settled_)
            return restore_ok_;
        settled_ = true;
        // Each entry is restored on its own: one that throws is recorded as not restored
        // and the others are still put back.
        for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
            try {
                restore_one(*it);
            } catch (...) {
                restore_ok_ = false;
            }
        }
        return restore_ok_;
    }

    /// Settles the guard WITHOUT touching the disk: the new files stay where they are
    /// and every kept copy stays too. Used when it cannot be known whether the registry
    /// row was written, so neither deleting the kept copies (a commit) nor putting them
    /// back (a rollback) is safe. The kept copies are then left for the operator.
    void abandon() noexcept { settled_ = true; }

    /// Plain text (not markup) for the answer to a request whose restore failed.
    [[nodiscard]] std::string restore_failure_text() const {
        std::string text = "The upload failed and the previous package could not be fully restored";
        if (kept_names_.empty())
            return text + "; see the server log.";
        text += kept_names_.size() == 1 ? ". The previous file is kept as "
                                        : ". The previous files are kept as ";
        for (std::size_t i = 0; i < kept_names_.size(); ++i) {
            if (i)
                text += ", ";
            text += kept_names_[i];
        }
        return text + "; see the server log.";
    }

private:
    enum class Predecessor {
        absent,  ///< nothing was at the path
        pending, ///< a kept copy is being made (it may or may not exist yet)
        kept,    ///< the previous file is kept under `backup`
    };
    struct Entry {
        std::filesystem::path live;
        std::filesystem::path backup; ///< the kept copy; empty when none is named
        Predecessor state;
    };

    static void log_kept_copy_left(const std::filesystem::path& backup,
                                   const std::error_code& ec) noexcept {
        try {
            spdlog::warn("OTA upload: the kept copy {} could not be removed: {}",
                         backup.filename().string(), ec.message());
        } catch (...) {
        }
    }

    void restore_one(const Entry& e) {
        std::error_code ec;
        switch (e.state) {
        case Predecessor::absent:
            std::filesystem::remove(e.live, ec);
            if (ec) {
                restore_ok_ = false;
                spdlog::error("OTA upload: the new {} could not be removed: {}",
                              e.live.filename().string(), ec.message());
            }
            return;
        case Predecessor::pending:
            // The live file was never touched; only a partial kept copy can exist.
            if (!e.backup.empty())
                std::filesystem::remove(e.backup, ec);
            return;
        case Predecessor::kept:
            break;
        }
        // Nothing was published over the path: the kept name and the live name are one
        // file, and a rename of one onto the other would leave both. Drop the kept name.
        std::error_code same_ec;
        const bool same = std::filesystem::equivalent(e.backup, e.live, same_ec);
        if (same && !same_ec) {
            std::filesystem::remove(e.backup, ec);
            if (ec)
                log_kept_copy_left(e.backup, ec);
            return;
        }
        std::filesystem::rename(e.backup, e.live, ec);
        if (ec) {
            restore_ok_ = false;
            kept_names_.push_back(e.backup.filename().string());
            spdlog::error("OTA upload: the previous {} could not be restored; it is kept as {}",
                          e.live.filename().string(), e.backup.filename().string());
        }
    }

    static std::string unique_suffix() {
        static std::atomic<unsigned long long> seq{0};
        const unsigned long long n = seq.fetch_add(1);
        unsigned long long salt = 0;
        try {
            std::random_device rd;
            salt = (static_cast<unsigned long long>(rd()) << 32) ^ rd();
        } catch (...) {
            // No entropy source: never a constant. The clock, the counter and the
            // counter's address keep two names apart across requests and processes.
            const auto ticks = static_cast<unsigned long long>(
                std::chrono::steady_clock::now().time_since_epoch().count());
            salt = ticks ^ (n * 0x9E3779B97F4A7C15ULL) ^
                   static_cast<unsigned long long>(reinterpret_cast<std::uintptr_t>(&seq));
        }
        return std::format("{:016x}_{}", salt, n);
    }

    std::vector<Entry> entries_;
    std::vector<std::string> kept_names_;
    bool settled_{false};
    bool restore_ok_{true};
};
} // namespace

std::string SettingsRoutes::render_tokens_fragment(const std::string& new_raw_token) {
    // Markup is a pure function (enrolment_render.cpp). A freshly minted raw token is shown
    // ONCE, so it is passed through even when the list read failed.
    auto tokens_result = auth_mgr_->list_enrollment_tokens();
    return enrolment::render_tokens(tokens_result ? &*tokens_result : nullptr, new_raw_token,
                                    std::chrono::system_clock::now());
}

std::string SettingsRoutes::render_api_tokens_fragment(const std::string& new_raw_token,
                                                       const std::string& filter_principal) {
    if (!api_token_store_ || !api_token_store_->is_open()) {
        return "<span class=\"muted\">API token store unavailable.</span>";
    }

    // The shared chrono formatter, not gmtime/strftime: an expiry past year 3000 made MSVC's
    // gmtime_s fail and strftime terminate the process, and POSIX printed a bogus date. A value
    // outside 1970..9999 reads "out of range".
    auto fmt_epoch = [](int64_t epoch) -> std::string {
        if (epoch == 0)
            return "Never";
        return enrolment::utc_stamp_epoch_secs(epoch);
    };

    // Scope by caller principal for non-admin sessions. list_tokens already
    // supports a principal_id filter — the same one used by
    // `GET /api/v1/tokens` at rest_api_v1.cpp:826 — so admins get the full
    // fleet view while regular users see only their own tokens. Closes the
    // cross-user token enumeration path that governance Gate 4 consistency
    // auditor flagged as BLOCKING (finding C1).
    auto tokens_res = api_token_store_->list_tokens(filter_principal);
    std::string html = "<table class=\"user-table\">"
                       "  <thead><tr><th>ID</th><th>Name</th><th>Type</th><th>Owner</th>"
                       "  <th>Created</th><th>Expires</th><th>Last Used</th>"
                       "  <th>Status</th><th></th></tr></thead>"
                       "  <tbody>";

    if (!tokens_res.has_value()) {
        // Authoritative store (ADR-0012 §1): surface a read failure rather than
        // render an empty "No API tokens" table that could hide a live credential.
        html += "<tr><td colspan=\"9\" class=\"feedback-error\">"
                "Token store unavailable — please retry.</td></tr></tbody></table>";
        return html;
    }
    const auto& tokens = *tokens_res;
    if (tokens.empty()) {
        html += "<tr><td colspan=\"9\" class=\"muted\">No API tokens created</td></tr>";
    } else {
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
        for (const auto& t : tokens) {
            std::string exp = t.expires_at == 0 ? "Never" : fmt_epoch(t.expires_at);

            bool expired = t.expires_at > 0 && t.expires_at < now;

            std::string status_cls, status_txt;
            if (t.revoked) {
                status_cls = "role-user";
                status_txt = "Revoked";
            } else if (expired) {
                status_cls = "role-user";
                status_txt = "Expired";
            } else {
                status_cls = "role-ok";
                status_txt = "Active";
            }

            std::string type_text = t.mcp_tier.empty() ? "API" : "MCP";
            std::string type_detail =
                t.mcp_tier.empty() ? "" : " (" + html_escape(t.mcp_tier) + ")";
            std::string type_cls = t.mcp_tier.empty() ? "role-badge" : "role-badge role-admin";

            html += "<tr><td><code>" + html_escape(t.token_id) +
                    "</code></td>"
                    "<td>" +
                    html_escape(t.name) +
                    "</td>"
                    "<td><span class=\"" +
                    type_cls + "\">" + type_text + "</span>" + type_detail +
                    "</td>"
                    "<td>" +
                    html_escape(t.principal_id) +
                    "</td>"
                    "<td>" +
                    fmt_epoch(t.created_at) +
                    "</td>"
                    "<td>" +
                    exp +
                    "</td>"
                    "<td>" +
                    fmt_epoch(t.last_used_at) +
                    "</td>"
                    "<td><span class=\"role-badge " +
                    status_cls + "\">" + status_txt +
                    "</span></td>"
                    "<td>";
            if (!t.revoked) {
                html += "<button class=\"btn btn-danger\" "
                        "hx-delete=\"/api/settings/api-tokens/" +
                        html_escape(t.token_id) +
                        "\" "
                        "hx-target=\"#api-token-section\" hx-swap=\"innerHTML\" "
                        "hx-confirm=\"Revoke API token &quot;" +
                        html_escape(t.token_id) +
                        "&quot;? Applications using this token will lose access.\""
                        ">Revoke</button>";
            }
            html += "</td></tr>";
        }
    }

    html += "  </tbody>"
            "</table>"
            "<form class=\"add-user-form\" hx-post=\"/api/settings/api-tokens\" "
            "      hx-target=\"#api-token-section\" hx-swap=\"innerHTML\">"
            "  <div class=\"mini-field\">"
            "    <label>Name</label>"
            "    <input type=\"text\" name=\"name\" placeholder=\"e.g. CI/CD pipeline\" "
            "style=\"width:160px\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>TTL (hours)</label>"
            "    <input type=\"text\" name=\"ttl_hours\" placeholder=\"0 = never\" "
            "style=\"width:120px\">"
            "    <small>SSO administrators: a token keeps administrator authority only if its "
            "lifetime is within the server limit (default 2160 hours).</small>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>MCP Tier</label>"
            "    <select name=\"mcp_tier\" style=\"width:150px\">"
            "      <option value=\"\">(none — API)</option>"
            "      <option value=\"readonly\">readonly</option>"
            "      <option value=\"operator\">operator</option>"
            "      <option value=\"supervised\">supervised</option>"
            "    </select>"
            "  </div>"
            "  <button class=\"btn btn-primary\" type=\"submit\">Create Token</button>"
            "</form>"
            "<div class=\"feedback\" id=\"api-token-feedback\"></div>";

    if (!new_raw_token.empty()) {
        html += "<div class=\"token-reveal\">"
                "  <div class=\"token-reveal-header\">"
                "    COPY THIS API TOKEN NOW — it will not be shown again"
                "  </div>"
                "  <code>" +
                html_escape(new_raw_token) +
                "</code><br>"
                "  <button class=\"btn btn-secondary btn-sm\" "
                "style=\"margin-top:0.5rem\" "
                "          data-copy-token>Copy to Clipboard</button>"
                "</div>";
    }

    return html;
}

namespace {
// In-page retry for a degraded Engine Principals fragment. A plain inline onclick (the dashboard
// CSP blocks hx-on) fires the event the section already listens for. The page itself must not be
// reloaded to retry: a freshly minted or rotated secret is shown outside this section and a
// reload discards it.
constexpr const char* kEngineRetryControl =
    "<button class=\"btn btn-secondary\" type=\"button\" "
    "onclick=\"htmx.trigger(document.body,'refreshEnginePrincipals')\">Retry</button> "
    "<span class=\"hint\">Retry here instead of reloading the page, which would discard a "
    "credential secret shown above.</span>";
} // namespace

std::string SettingsRoutes::render_engine_principals_fragment(
    const std::function<bool()>& may_read_audit, std::optional<std::size_t>* roster_count) {
    if (roster_count)
        roster_count->reset();
    if (!engine_principal_store_ || !engine_principal_store_->is_open()) {
        return "<span class=\"muted\">Engine Principals store unavailable "
               "(not configured — requires PostgreSQL, design doc §3.1).</span>";
    }

    // The shared chrono formatter, not gmtime/strftime: an expiry past year 3000 made MSVC's
    // gmtime_s fail and strftime terminate the process, and POSIX printed a bogus date. A value
    // outside 1970..9999 reads "out of range".
    auto fmt_epoch = [](int64_t epoch) -> std::string {
        if (epoch == 0)
            return "—";
        return enrolment::utc_stamp_epoch_secs(epoch);
    };

    // Admin/auditor list surface — every engine principal, any lifecycle
    // state, so revoked rows stay visible (never quietly dropped from the
    // console — design doc §3.1 / §12 decision 1).
    // CHECKED roster read: the plain `list_all` returns an empty vector on a pool-lease
    // timeout or query failure, which would render "No engine principals" during an outage.
    auto principals_res = engine_principal_store_->list_all_checked(/*include_revoked=*/true);
    if (!principals_res) {
        spdlog::warn("settings engine-principals: roster read failed: {}", principals_res.error());
        return "<div class=\"muted\">Engine principals unavailable: the list could not be "
               "read. " + std::string(kEngineRetryControl) + "</div>";
    }
    const auto& principals = *principals_res;
    if (roster_count)
        *roster_count = principals.size();

    std::string html = "<table class=\"user-table\">"
                       "  <thead><tr><th>Principal ID</th><th>Display Name</th><th>Owner</th>"
                       "  <th>Classification</th><th>Lifecycle</th><th>Active Creds</th>"
                       "  <th>Revocation</th><th></th></tr></thead>"
                       "  <tbody>";

    // True once a credential read has failed, or from the start when no token store was ever
    // wired: either way no row can show a credential count, the row hint points at the Retry
    // control, and the revoke-detail lookups below are skipped.
    bool credentials_unreadable = (api_token_store_ == nullptr);
    // The AuditLog:Read answer, asked once and only when a revoked row needs it. True from the
    // first failed audit read: the remaining revoked rows are not queried (the same latch as
    // `credentials_unreadable`, for the same reason: each failing read waits out its pool's
    // timeout, so a per-row retry would hold this request for roughly N x that).
    std::optional<bool> audit_readable;
    bool audit_unreadable = false;
    if (principals.empty()) {
        html += "<tr><td colspan=\"8\" class=\"muted\">No engine principals</td></tr>";
    } else {
        for (const auto& p : principals) {
            const bool active = p.lifecycle_state == "active";
            const std::string status_cls = active ? "role-ok" : "role-user";
            const std::string status_txt = active ? "Active" : "Revoked";

            // CHECKED read: the plain accessor turns a closed store, pool-lease timeout or
            // query failure into an empty vector, which this cell would show as "0" for a
            // principal that holds a live credential. A read that cannot answer says so in
            // the cell and leaves the rest of the row (read from the principal store) intact.
            // After the first failed read the remaining rows are marked unavailable without
            // another credential read (and without the revoke-detail audit lookup below, which
            // waits on the same pool): each failing read waits out its store's lease timeout, so
            // retrying per row would hold this request for roughly N x that timeout. A store
            // that was never wired is treated the same way from the first row.
            std::size_t active_creds = 0;
            bool creds_known = false;
            if (!credentials_unreadable) {
                auto checked = api_token_store_->list_active_for_principal_checked(p.principal_id);
                if (checked) {
                    active_creds = checked->size();
                    creds_known = true;
                } else {
                    credentials_unreadable = true;
                }
            }
            const std::string active_creds_cell =
                creds_known ? std::to_string(active_creds)
                            : std::string("<span class=\"muted\">unavailable</span>");

            // Revoked rows MUST surface the `superseded_by` linkage AND the
            // recorded revoke detail explicitly (design doc §3.1 / §12
            // decision 1) — never a seamless merged history that hides that
            // a revocation occurred. `EnginePrincipalRow` carries no reason
            // column of its own (`revoke()` takes no reason parameter —
            // store schema is frozen for this PR); best-effort recover the
            // audit trail's own detail string for the EARLIEST RETAINED committed
            // revoke record: "credentials_revoked=N[; superseded_by=X]" from the
            // REST DELETE route, or the operator's typed reason from the MCP tool.
            // The row is selected by `committed_revoke_detail`, the Access
            // tokens panel's own rule (the OLDEST success in the bounded read): a
            // later FAILED attempt writes the same action with a store error string
            // as its detail, and a retried revoke writes a newer success row (through
            // the REST route its detail is `credentials_revoked=0`, with
            // `; superseded_by=X` appended when the retry names a successor; through
            // the MCP tool it is the retry's own typed reason); neither is chosen
            // while an older success survives. The cell is labelled "earliest retained record" because
            // the read cannot say it is THE revocation's record, and it is not when
            // (1) audit retention pruned the revoking row but a later retry survives,
            // (2) the revoke committed but its success row failed to persist (the
            // route answers 503), so a later retry of the same revoke (text of the
            // kind just described) is the first success row, (3) the credentials
            // were revoked but the identity step then failed (the count is only in
            // that call's failure row; the repeat writes `credentials_revoked=0`
            // through the route, or its own typed reason through the MCP tool),
            // (4) two revokes raced and the loser's success row (it carries
            // `revoked_by_concurrent_request`) is the older, or (5) an MCP revoke
            // given no reason wrote an empty detail, which reads "(not recorded)".
            // Best-effort evidence; the facts beside it come from the principal
            // store. It is the audit trail's text, so it is shown only to a caller
            // who passes the AuditLog:Read probe (the handler's quiet one); everyone
            // else gets the cell without it.
            // Three DIFFERENT outcomes, distinguished: "(not recorded)" when the
            // store answered and held no committed revoke text (no committed revoke
            // at all, or a committed MCP revoke whose detail is empty),
            // "(unavailable)" when it could not answer at all, "(withheld: ...)"
            // when the caller may not read the audit trail or that could not be
            // confirmed. Collapsing them
            // would state a fact the read never established; the revocation facts
            // beside it come from the principal store and are unaffected either way.
            // A full window (more than kRevokeHistoryWindow events) adds the Access
            // panel's caveat: the text may be a retry, not the revoke.
            std::string revocation_cell = "—";
            if (!active) {
                std::string linkage =
                    p.superseded_by.empty()
                        ? "<em class=\"muted\">no successor recorded</em>"
                        : ("superseded by <code>" + html_escape(p.superseded_by) + "</code>");
                std::string audit_detail = "(not recorded)";
                bool truncated = false;
                bool have_detail = false;
                if (!audit_readable)
                    audit_readable = may_read_audit && may_read_audit();
                if (!*audit_readable) {
                    audit_detail = "(withheld: needs AuditLog:Read, or it could not be confirmed)";
                } else if (credentials_unreadable || audit_unreadable) {
                    // A pool is already failing reads; do not queue another lease wait per
                    // revoked row (revoked rows are never pruned, so they only accumulate).
                    // "(unavailable)" here means "not looked up", not "the audit store failed":
                    // rows rendered before the first failed read still show their real detail.
                    audit_detail = "(unavailable)";
                } else if (audit_store_) {
                    AuditQuery q;
                    q.target_type = "EnginePrincipal";
                    q.target_id = p.principal_id;
                    // Exact match: AuditQuery drops an `action_prefixes` entry carrying `_`
                    // (a LIKE metacharacter), so the prefix form never matched this verb.
                    q.action = "engine_principal.revoke";
                    q.limit = access_tokens::kRevokeHistoryQueryLimit; // newest first
                    // Best-effort HTML cell (not an evidence endpoint): on a
                    // degrade (nullopt, ADR-0040) say so rather than 503-ing the
                    // whole settings page.
                    auto events = audit_store_->query(q);
                    if (!events) {
                        audit_detail = "(unavailable)";
                        audit_unreadable = true;
                    } else {
                        auto rd = access_tokens::revoke_detail_from(std::move(*events));
                        truncated = rd.truncated;
                        if (!rd.text.empty()) {
                            audit_detail = std::move(rd.text);
                            have_detail = true;
                        }
                    }
                }
                std::string detail_html = html_escape(audit_detail);
                if (truncated)
                    detail_html += access_tokens::revoke_truncation_hint(have_detail);
                revocation_cell = linkage +
                                  "<br><span class=\"hint\">Detail (earliest retained record): " +
                                  detail_html + "</span>";
                if (p.revoked_at > 0) {
                    revocation_cell += "<br><span class=\"hint\">" +
                                        fmt_epoch(p.revoked_at) + "</span>";
                }
            }

            html += "<tr><td><code>" + html_escape(p.principal_id) +
                    "</code></td>"
                    "<td>" +
                    html_escape(p.display_name) +
                    "</td>"
                    "<td>" +
                    html_escape(p.owner_username) +
                    "</td>"
                    "<td>" +
                    html_escape(p.classification) +
                    "</td>"
                    "<td><span class=\"role-badge " +
                    status_cls + "\">" + status_txt +
                    "</span></td>"
                    "<td>" +
                    active_creds_cell +
                    "</td>"
                    "<td>" +
                    revocation_cell +
                    "</td>"
                    "<td>";

            if (active) {
                // Every mutation form below is a PLAIN <form> — deliberately
                // NO hx-post/hx-target/hx-swap. The real REST surface
                // (rest_api_v1.cpp's /api/v1/engine-principals/*) parses a
                // JSON body (`nlohmann::json::parse(req.body, ...)`), but
                // htmx's native form submission serializes
                // `application/x-www-form-urlencoded` — every one of those
                // routes would 400 "invalid JSON" if htmx submitted them
                // directly (there is no bundled json-enc extension). The
                // page's body-level delegated `submit` listener
                // (settings_ui.cpp) intercepts these via their
                // `data-engine-action`/`data-principal-id` markers, builds
                // the JSON body itself, and does a plain `fetch()` — the
                // SAME pattern instruction_ui.cpp's execute-instruction
                // button already uses for a JSON REST endpoint. That
                // listener also fires `refreshEnginePrincipals` on success
                // (the fragment's own `hx-trigger` above listens for it) and
                // extracts a freshly-minted/rotated secret from the response
                // body's real key (`data.token`, under the `ok_json`
                // envelope's `data` wrapper) into #engine-principal-reveal
                // below — never the guessed `token|raw_token|secret|
                // raw_secret` union an earlier draft used before the actual
                // route was read.
                //
                // `data-confirm` is a plain string the same listener passes
                // to `window.confirm()` before firing the request — NOT
                // htmx's own `hx-confirm` (that only fires for htmx-owned
                // hx-post/hx-get triggers, which these forms deliberately
                // are not).
                if (!creds_known) {
                    // The credential store could not answer, so neither "Mint" (no live
                    // credential) nor "Rotate" (exactly one) can be offered truthfully.
                    html += "<span class=\"hint\">Credential state unavailable; "
                            "use Retry below.</span> ";
                } else if (active_creds == 0) {
                    // No live credential yet — this principal needs an
                    // initial mint (POST .../credentials), not a rotate
                    // (rotate_engine_credential requires exactly one active
                    // credential already).
                    html += "<form style=\"display:inline\" data-engine-action=\"mint\" "
                            "data-principal-id=\"" +
                            html_escape(p.principal_id) +
                            "\">"
                            "<input type=\"hidden\" name=\"ttl_days\" value=\"90\">"
                            "<button class=\"btn btn-secondary\" type=\"submit\">"
                            "Mint</button></form> ";
                } else {
                    // Rotate credential — overlap-pair rotation (design doc §7).
                    html += "<form style=\"display:inline\" data-engine-action=\"rotate\" "
                            "data-principal-id=\"" +
                            html_escape(p.principal_id) +
                            "\">"
                            "<input type=\"hidden\" name=\"overlap_secs\" value=\"86400\">"
                            "<button class=\"btn btn-secondary\" type=\"submit\" "
                            "data-confirm=\"Rotate credential for &quot;" +
                            html_escape(p.principal_id) +
                            "&quot;? A 24h overlap window keeps both credentials valid.\">"
                            "Rotate</button></form> ";
                }

                // Admin-forced owner transfer — never depends on the
                // outgoing owner's cooperation (design doc §3.1).
                html += "<form style=\"display:inline\" data-engine-action=\"transfer\" "
                        "data-principal-id=\"" +
                        html_escape(p.principal_id) +
                        "\">"
                        "<input type=\"text\" name=\"new_owner\" placeholder=\"new owner\" "
                        "style=\"width:110px\" required>"
                        "<button class=\"btn btn-secondary\" type=\"submit\">"
                        "Transfer</button></form> ";

                // Revoke — terminal, never un-revocable (design doc §3.1 /
                // §12 decision 1). The REST DELETE route's only body field
                // is the OPTIONAL `superseded_by` (a revoke-and-replace
                // link) — it has no operator-reason field at all, so this
                // input is optional, not required (an earlier draft
                // required a free-text "reason" the route never consumed).
                html += "<form style=\"display:inline\" data-engine-action=\"revoke\" "
                        "data-principal-id=\"" +
                        html_escape(p.principal_id) +
                        "\">"
                        "<input type=\"text\" name=\"superseded_by\" "
                        "placeholder=\"successor id (optional)\" "
                        "style=\"width:190px\">"
                        "<button class=\"btn btn-danger\" type=\"submit\" "
                        "data-confirm=\"Revoke engine principal &quot;" +
                        html_escape(p.principal_id) +
                        "&quot;? This is TERMINAL — never un-revocable; recovery mints a "
                        "successor.\">Revoke</button></form>";
            }

            html += "</td></tr>";
        }
    }

    html += "  </tbody></table>";
    // Only with rows: an empty roster has no row hint to point at it. With no token store wired
    // `credentials_unreadable` is true from the start, so a roster with rows DOES draw the Retry
    // (a Retry cannot fix an unwired server; that is a test or embedding seam), and an empty one
    // does not.
    if (credentials_unreadable && !principals.empty())
        html += "<p>" + std::string(kEngineRetryControl) + "</p>";

    // NOTE: the one-time-reveal target (#engine-principal-reveal) is
    // DELIBERATELY NOT emitted here — it lives in the static page shell
    // (settings_ui.cpp), OUTSIDE this fragment's own auto-refreshing
    // container. This fragment's entire innerHTML is replaced on every
    // `refreshEnginePrincipals` trigger — including the one a successful
    // mint/rotate fires immediately after populating the reveal panel — so
    // a reveal element nested in here would be wiped the instant it
    // appeared. See settings_ui.cpp's comment at the same id.

    // Plain <form> (no hx-post) — same JSON-vs-form-urlencoded reasoning as
    // the per-row mutation forms above; the body-level submit listener
    // (settings_ui.cpp) builds the REST route's actual JSON body
    // `{slug, display_name, owner_username, justification, classification}`
    // (the route derives `principal_id = "engine:" + slug` itself — the
    // field the form submits is the bare slug, not a pre-built
    // "engine:"-prefixed principal_id).
    html += "<form class=\"add-user-form\" data-engine-action=\"create\">"
            "  <div class=\"mini-field\">"
            "    <label>Slug</label>"
            "    <input type=\"text\" name=\"slug\" placeholder=\"vuln-uce\" "
            "style=\"width:140px\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Display Name</label>"
            "    <input type=\"text\" name=\"display_name\" placeholder=\"Vuln UCE\" "
            "style=\"width:120px\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Owner</label>"
            "    <input type=\"text\" name=\"owner_username\" placeholder=\"username\" "
            "style=\"width:100px\" required>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Classification</label>"
            "    <select name=\"classification\" style=\"width:90px\" required>"
            "      <option value=\"internal\">internal</option>"
            "      <option value=\"external\">external</option>"
            "    </select>"
            "  </div>"
            "  <div class=\"mini-field\">"
            "    <label>Justification</label>"
            "    <input type=\"text\" name=\"justification\" placeholder=\"grant reason\" "
            "style=\"width:140px\" required>"
            "  </div>"
            "  <button class=\"btn btn-primary\" type=\"submit\">Create</button>"
            "</form>"
            "<div class=\"feedback\" id=\"engine-principal-feedback\"></div>";

    return html;
}

namespace {

/// Format an epoch-milliseconds timestamp for display; 0 -> "n/a" (matches
/// AccessReviewRow::last_activity_ms / AccessReviewAttestationRow::
/// decided_at_ms's "0 = unknown/not yet" convention).
std::string ar_fmt_epoch_ms(int64_t epoch_ms) {
    if (epoch_ms == 0)
        return "n/a";
    return enrolment::utc_stamp_epoch_secs(epoch_ms / 1000);
}

/// The Scope cell of a frozen grant (#6969): "Fleet-wide", "Group: <name>" with the id as the
/// tooltip, or "Group: name unavailable (<id>)". Built from the attestation row alone (the name is
/// read from the frozen snapshot); nothing here dereferences a live management group.
std::string ar_scope_cell(const AccessReviewAttestationRow& a) {
    const auto cell = scope_cell(a.scope_group_id, snapshot_scope_group_name(a.grant_snapshot));
    std::string out = "<td";
    if (!cell.title.empty())
        out += " title=\"" + html_escape(cell.title) + "\"";
    return out + ">" + html_escape(cell.text) + "</td>";
}

/// The self-contained JS helper block for the Access Reviews fragment's
/// write actions. Emitted ONCE, inside the top-level fragment
/// (render_access_review_fragment) — the campaign sub-fragment is always
/// swapped as a DESCENDANT of that fragment's DOM (see #ar-campaign below),
/// so these globals stay available across every `arLoadCampaign` refresh
/// without re-declaring them. htmx re-executes inline <script> tags found in
/// swapped content (`allowScriptTags` default true — see static_js_bundle.cpp),
/// but redeclaring `function` statements is itself harmless in JS, so a
/// double-load (e.g. re-selecting the Settings nav item) is not a bug either
/// way.
///
/// Deliberately plain `fetch()`, not `hx-post` — the target REST endpoints
/// (rest_api_v1.cpp) parse a JSON body (`nlohmann::json::parse(req.body)`,
/// no bundled json-enc extension), while htmx's native form/attribute
/// submission serializes `application/x-www-form-urlencoded` and would 400
/// "invalid JSON". Same reasoning + precedent as the Engine Principals
/// fragment's data-engine-action forms above. Also CSP-safe: a plain
/// `onclick="arFoo(this)"` attribute (allowed by `unsafe-inline`), never
/// `hx-on` (blocked — compiles via `new Function()`, `unsafe-eval` is not
/// granted).
const char* const kAccessReviewScript = R"JS(
<script>
function arFeedback(msg, isError) {
  var fb = document.getElementById('ar-feedback');
  if (!fb) return;
  fb.textContent = msg;
  fb.style.color = isError ? 'var(--bad)' : 'var(--ok)';
}
function arPost(url, body, onSuccess, onFailure) {
  fetch(url, {
    method: 'POST',
    credentials: 'include',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(body || {})
  }).then(function (r) {
    return r.text().then(function (t) {
      var data = {};
      try { data = JSON.parse(t); } catch (e) {}
      if (!r.ok) {
        // The error envelope is {error: {message, ...}}: read the message, not the object (a
        // plain string `error` and a top-level `message` stay accepted).
        var e = data && data.error;
        var msg = (e && (typeof e === 'string' ? e : e.message)) || (data && data.message) ||
                  ('Action failed (' + r.status + ')');
        arFeedback(msg, true);
        if (onFailure) onFailure();
        return;
      }
      arFeedback('Done.', false);
      if (onSuccess) onSuccess(data);
    });
  }).catch(function () {
    arFeedback('Network error — the action may not have applied', true);
    if (onFailure) onFailure();
  });
}
function arLoadCampaign(id) {
  htmx.ajax('GET', '/fragments/settings/access-reviews/campaign?id=' + encodeURIComponent(id),
            {target: '#ar-campaign', swap: 'innerHTML'});
}
function arOpenCampaign(form) {
  var title = (form.elements['title'].value || '').trim();
  if (!title) return false;
  arPost('/api/v1/access-reviews', {title: title}, function (data) {
    // The success body is the A4 envelope {data: {campaign_id, grant_count}, meta}.
    var d = data && data.data;
    if (d && d.campaign_id) arLoadCampaign(d.campaign_id);
  });
  return false;
}
function arAttest(btn) {
  var d = btn.dataset;
  var scopeText = d.scope === 'management_group' ? 'on management group "' + d.scopeGroupId + '"'
                                                 : 'fleet-wide';
  if (d.decision === 'flagged_revoke' &&
      !window.confirm('Flag ' + d.principalType + ' "' + d.principalId + '" role "' + d.roleName +
                       '" (' + scopeText + ') for revocation? ' +
                       'This records evidence only. It does NOT revoke the grant.')) {
    return;
  }
  var row = btn.closest('tr');
  var justEl = row ? row.querySelector('[data-ar-justification]') : null;
  // Every extra click would be a valid request that appends another decision, so every
  // decision button in the campaign stays disabled until the answer arrives (re-enabled only on
  // failure; on success the campaign is re-drawn).
  var btns = document.querySelectorAll('#ar-campaign button');
  function arSetBusy(busy) { for (var i = 0; i < btns.length; i++) btns[i].disabled = busy; }
  arSetBusy(true);
  arPost('/api/v1/access-reviews/' + encodeURIComponent(d.campaignId) + '/attestations', {
    principal_type: d.principalType,
    principal_id: d.principalId,
    role_name: d.roleName,
    scope: d.scope,
    scope_group_id: d.scopeGroupId,
    decision: d.decision,
    justification: justEl ? justEl.value : ''
  }, function (data) {
    // The success body is the A4 envelope {data: {recorded, decision_seq, previous_decision}}.
    // Another reviewer may have decided this grant since the page was drawn: say so.
    var r = data && data.data;
    if (r && typeof r.previous_decision === 'string' && r.previous_decision !== 'pending')
      arFeedback('Done. This replaced an earlier "' + r.previous_decision + '" decision; the ' +
                 'earlier decision stays in the history.', false);
    arLoadCampaign(d.campaignId);
  }, function () { arSetBusy(false); });
}
function arCloseCampaign(btn) {
  var id = btn.dataset.campaignId;
  if (!window.confirm('Close review campaign ' + id + '? An incomplete review can still be closed.'))
    return;
  arPost('/api/v1/access-reviews/' + encodeURIComponent(id) + '/close', null,
         function () { arLoadCampaign(id); });
}
</script>
)JS";

} // namespace

std::string SettingsRoutes::render_access_review_fragment(const httplib::Request& req,
                                                           AccessReviewReadAudit* audit) {
    // Periodic Access Reviews (SOC 2 CC6.2). This dashboard fragment is a
    // CONVENIENCE surface only — GET /api/v1/access-reviews/export and the
    // full /api/v1/access-reviews* campaign lifecycle (rest_api_v1.cpp) plus
    // their MCP twins are the ADR-1005 API-parity surface; the write
    // controls below call those same REST routes directly (see
    // kAccessReviewScript) rather than duplicating AccessReviewStore writes
    // in this file.
    // NOTE: deliberately no outer `<div id="access-review-section">` wrapper
    // here — that id belongs to the STATIC shell div in settings_ui.cpp
    // (hx-swap="innerHTML" target); this fragment's output becomes that
    // div's inner content, mirroring render_api_tokens_fragment's convention.
    std::string html;
    html += kAccessReviewScript;
    html += "<div class=\"feedback\" id=\"ar-feedback\"></div>";

    html += "<div style=\"margin-bottom:0.75rem\">"
            "<a class=\"btn btn-secondary btn-sm\" "
            "href=\"/api/v1/access-reviews/export?format=csv\">Download CSV</a>"
            "</div>";

    auto* auth_db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
    auto rows_res = build_access_review(auth_db, rbac_store_, engine_principal_store_,
                                        api_token_store_, directory_sync_,
                                        access_review_grant_owner_);

    html += "<table class=\"user-table\">"
            "<thead><tr><th>Principal</th><th>Scope</th><th>Roles</th><th>Perms</th>"
            "<th>Last activity</th><th>Classification</th><th>Lifecycle</th><th>Source</th>"
            "</tr></thead><tbody>";

    if (!rows_res.has_value()) {
        // Mirrors render_api_tokens_fragment's read-failure posture (ADR-0012
        // §1): surface the failure rather than render an empty table that
        // could be misread as "zero grants exist" — a false negative in
        // exactly the evidence this feature exists to produce.
        html += "<tr><td colspan=\"8\" class=\"feedback-error\">Access review data unavailable (" +
                html_escape(rows_res.error()) + ") — please retry.</td></tr></tbody></table>";
        return html;
    }

    const auto& rows = *rows_res;
    // The table is a read of the same population as the grant export, so it owes the same row
    // (the route writes it, after the response is composed). Same `detail` shape as the Access
    // page's current-grants panel (`format=view`), plus ` surface=settings` so the two panels can
    // be told apart (the Settings panel loads with the Settings page; the Access panel on a click).
    if (audit) {
        audit->exported_detail =
            "format=view rows=" + std::to_string(rows.size()) +
            " rbac_enforcement=" + access_review_rbac_enforcement(rbac_store_) +
            " group_scoped_rows=" + std::to_string(count_group_scoped_rows(rows)) +
            " surface=settings";
    }
    if (rows.empty()) {
        html += "<tr><td colspan=\"8\" class=\"muted\">No grants found</td></tr>";
    } else {
        // Render-capped so a large RBAC population can't emit an unbounded
        // HTML fragment (mirrors inventory_ui.cpp's kDeviceRenderCap
        // pattern) — the CSV export above is the authoritative full-set
        // evidence surface, not this table.
        constexpr std::size_t kAccessReviewRenderCap = 1000;
        const std::size_t total = rows.size();
        const std::size_t shown = total > kAccessReviewRenderCap ? kAccessReviewRenderCap : total;
        for (std::size_t i = 0; i < shown; ++i) {
            const auto& r = rows[i];
            std::string roles_joined;
            for (std::size_t j = 0; j < r.roles.size(); ++j) {
                if (j)
                    roles_joined += ", ";
                roles_joined += r.roles[j];
            }
            std::string principal_label =
                r.display_name.empty() ? r.principal_id : r.display_name;
            std::string last_activity = r.last_activity_ms == 0
                                            ? "n/a"
                                            : ar_fmt_epoch_ms(r.last_activity_ms) + " (" +
                                                  r.last_activity_kind + ")";

            html += "<tr><td><span class=\"role-badge\">" + html_escape(r.principal_type) +
                    "</span> " + html_escape(principal_label);
            if (!r.owner_or_email.empty()) {
                html += "<br><span class=\"hint\">" +
                        html_escape(r.owner_or_email) + "</span>";
            }
            const auto scope = scope_cell(r.scope_group_id, r.scope_group_name);
            html += "</td><td";
            if (!scope.title.empty())
                html += " title=\"" + html_escape(scope.title) + "\"";
            html += ">" + html_escape(scope.text) +
                    "</td>"
                    "<td>" +
                    html_escape(roles_joined) +
                    "</td>"
                    "<td>" +
                    std::to_string(r.effective_permission_count) +
                    "</td>"
                    "<td>" +
                    html_escape(last_activity) +
                    "</td>"
                    "<td>" +
                    html_escape(r.classification) +
                    "</td>"
                    "<td>" +
                    html_escape(r.lifecycle_state) +
                    "</td>"
                    "<td>" +
                    html_escape(r.source) +
                    "</td></tr>";
        }
        html += "</tbody></table>";
        if (total > kAccessReviewRenderCap) {
            html += "<div class=\"hint\" style=\"margin-top:0.3rem\">Showing " +
                    std::to_string(shown) + " of " + std::to_string(total) +
                    " grant rows — the CSV export above has the complete evidence set.</div>";
        }
    }
    if (rows.empty())
        html += "</tbody></table>";

    // Open-review-campaign control — probed against a throwaway response so
    // a read-only auditor gets an honest omission rather than a swallowed
    // 403 (mirrors dex_routes.cpp's can_execute pattern). The probe is
    // against the SAME securable:operation the REST POST route itself
    // gates (AccessReview:Attest).
    httplib::Response probe;
    bool can_attest = perm_fn_(req, probe, "AccessReview", "Attest");

    if (can_attest) {
        html += "<form onsubmit=\"return arOpenCampaign(this)\" "
                "style=\"display:flex;gap:0.5rem;align-items:flex-end;margin-top:1rem\">"
                "<div class=\"mini-field\" style=\"flex:1\">"
                "<label>Campaign title</label>"
                "<input type=\"text\" name=\"title\" placeholder=\"e.g. Q3 2026 access review\" "
                "maxlength=\"256\" required>"
                "</div>"
                "<button class=\"btn btn-primary\" type=\"submit\">Open review campaign</button>"
                "</form>";
    }

    std::string campaign_id = req.has_param("campaign_id") ? req.get_param_value("campaign_id") : "";
    html += render_access_review_campaign_fragment(req, campaign_id, audit);

    return html;
}

std::string
SettingsRoutes::render_access_review_campaign_fragment(const httplib::Request& req,
                                                        const std::string& campaign_id,
                                                        AccessReviewReadAudit* audit) {
    std::string html = "<div id=\"ar-campaign\">";
    if (campaign_id.empty()) {
        html += "</div>";
        return html;
    }

    if (!access_review_store_ || !access_review_store_->is_open()) {
        html += "<div class=\"feedback-error\">Access review campaign store unavailable — "
                "please retry.</div></div>";
        return html;
    }

    // A malformed id never reaches the store; the shared validator is the one REST, MCP and the
    // Access page use.
    if (!valid_campaign_id(campaign_id)) {
        html += "<div class=\"feedback-error\">No campaign with that id.</div></div>";
        return html;
    }

    auto view_res = access_review_store_->get_campaign(campaign_id);
    if (!view_res.has_value()) {
        // The store's machine-checkable "not_found: " prefix separates an unknown campaign id
        // (it answered) from a genuine read failure. Neither shows the store's own text, which
        // carries its classification prefix. A genuine read failure is logged.
        if (view_res.error().starts_with("not_found:")) {
            html += "<div class=\"feedback-error\">No campaign with that id.</div></div>";
            return html;
        }
        spdlog::warn("settings access-review campaign: read failed: {}",
                     ::yuzu::log_key_token(view_res.error()));
        html += "<div class=\"feedback-error\">Access review campaign could not be read. "
                "Please retry.</div></div>";
        return html;
    }
    const auto& view = *view_res;
    // The campaign's frozen population and every decision are about to be served: owed a row.
    // The id passed `valid_campaign_id`, so it is safe as an audit target.
    if (audit)
        audit->served_campaign_id = campaign_id;

    httplib::Response probe;
    bool can_attest = perm_fn_(req, probe, "AccessReview", "Attest");
    bool is_open_campaign = view.campaign.status == "open";
    // The signed-in reviewer: the server refuses a reviewer who is the subject of a user grant,
    // so that row shows no Attest or Flag (a courtesy, not the control), like the Access page.
    std::string viewer;
    if (can_attest && auth_fn_) {
        httplib::Response who_probe;
        if (auto who = auth_fn_(req, who_probe))
            viewer = who->username;
    }

    html += "<h4 style=\"margin:1rem 0 0.25rem\">Campaign: " + html_escape(view.campaign.title) +
            " <span class=\"role-badge " + (is_open_campaign ? "role-admin" : "role-user") +
            "\">" + html_escape(view.campaign.status) + "</span></h4>";
    html += "<div class=\"hint\" style=\"margin-bottom:0.5rem\">" +
            std::to_string(view.pending_count) + " pending of " +
            std::to_string(view.attestations.size()) + " grant(s) reviewed — opened by " +
            html_escape(view.campaign.created_by);
    if (!view.campaign.closed_by.empty()) {
        html += ", closed by " + html_escape(view.campaign.closed_by);
    }
    html += "</div>";

    if (can_attest && is_open_campaign) {
        html += "<button class=\"btn btn-secondary btn-sm\" "
                "style=\"margin-bottom:0.5rem\" "
                "data-campaign-id=\"" +
                html_escape(campaign_id) + "\" onclick=\"arCloseCampaign(this)\">Close campaign</button>";
    }

    html += "<table class=\"user-table\"><thead><tr><th>Principal</th><th>Role</th>"
            "<th>Scope</th><th>Decision</th><th>Reviewer</th><th>Decided</th>";
    if (can_attest)
        html += "<th>Justification</th><th></th>";
    html += "</tr></thead><tbody>";

    if (view.attestations.empty()) {
        html += "<tr><td colspan=\"" + std::to_string(can_attest ? 8 : 6) +
                "\" class=\"muted\">No frozen grants in this campaign</td></tr>";
    } else {
        for (const auto& a : view.attestations) {
            bool pending = a.decision == "pending";
            const bool own =
                !viewer.empty() && a.principal_type == "user" && a.principal_id == viewer;
            const bool editable = pending && is_open_campaign && !own;
            std::string decision_cls = pending                         ? "role-user"
                                       : a.decision == "flagged_revoke" ? "role-warn"
                                                                        : "role-ok";
            html += "<tr><td><span class=\"role-badge\">" + html_escape(a.principal_type) +
                    "</span> " + html_escape(a.principal_id) +
                    "</td>"
                    "<td>" +
                    html_escape(a.role_name) + "</td>" + ar_scope_cell(a) +
                    "<td><span class=\"role-badge " +
                    decision_cls + "\">" + html_escape(a.decision) +
                    "</span></td>"
                    "<td>" +
                    (a.reviewer.empty() ? "—" : html_escape(a.reviewer)) +
                    "</td>"
                    "<td>" +
                    ar_fmt_epoch_ms(a.decided_at_ms) + "</td>";
            if (can_attest) {
                html += "<td>";
                if (editable) {
                    html += "<input type=\"text\" data-ar-justification placeholder=\"optional\" "
                            "style=\"width:140px\">";
                } else {
                    html += a.justification.empty() ? "—" : html_escape(a.justification);
                }
                html += "</td><td>";
                if (pending && is_open_campaign && own) {
                    html += "<span class=\"hint\">Another reviewer must decide</span>";
                } else if (editable) {
                    html += "<button class=\"btn btn-primary\" "
                            "data-campaign-id=\"" +
                            html_escape(campaign_id) + "\" data-principal-type=\"" +
                            html_escape(a.principal_type) + "\" data-principal-id=\"" +
                            html_escape(a.principal_id) + "\" data-role-name=\"" +
                            html_escape(a.role_name) + "\" data-scope=\"" +
                            html_escape(std::string(scope_kind(a.scope_group_id))) +
                            "\" data-scope-group-id=\"" + html_escape(a.scope_group_id) +
                            "\" data-decision=\"attested\" "
                            "onclick=\"arAttest(this)\">Attest</button> "
                            "<button class=\"btn btn-danger\" "
                            "data-campaign-id=\"" +
                            html_escape(campaign_id) + "\" data-principal-type=\"" +
                            html_escape(a.principal_type) + "\" data-principal-id=\"" +
                            html_escape(a.principal_id) + "\" data-role-name=\"" +
                            html_escape(a.role_name) + "\" data-scope=\"" +
                            html_escape(std::string(scope_kind(a.scope_group_id))) +
                            "\" data-scope-group-id=\"" + html_escape(a.scope_group_id) +
                            "\" data-decision=\"flagged_revoke\" "
                            "onclick=\"arAttest(this)\">Flag for revocation (records evidence; "
                            "does not revoke)</button>";
                }
                html += "</td>";
            }
            html += "</tr>";
        }
    }
    html += "</tbody></table></div>";
    return html;
}

void SettingsRoutes::respond_mfa_factor_changed(httplib::Response& res,
                                                const auth::Session& session,
                                                std::string_view route) {
    if (metrics_registry_) {
        metrics_registry_
            ->counter("yuzu_auth_mfa_factor_changed_total", {{"route", std::string(route)}})
            .increment();
    }
    constexpr const char* kMessage =
        "Your MFA factor changed while this request was in flight. Reload the page; if you are "
        "asked to sign in again, do so.";
    res.status = 409;
    // htmx swaps no 4xx body, so say it in a toast as well (the dashboard's conflict posture,
    // respond_last_administrator_refused). The constant is safe in the hand-built JSON.
    const nlohmann::json toast = {{"showToast", {{"message", kMessage}, {"level", "error"}}}};
    res.set_header("HX-Trigger", toast.dump());
    res.set_content(render_mfa_fragment(session, {}, {}, {}, {}, kMessage),
                    "text/html; charset=utf-8");
}

std::string SettingsRoutes::render_mfa_fragment(const auth::Session& session,
                                                const std::string& new_otpauth_uri,
                                                const std::string& new_secret_b32,
                                                const std::vector<std::string>& new_recovery_codes,
                                                const std::string& enrollment_pending_for_verify,
                                                const std::string& error_msg) {
    // The fragment renders one of: store unavailable, SSO-managed, status unavailable,
    //   1. Not enrolled — "Set up two-factor"
    //   2. Provisional (enrollment initiated, code not yet verified) — secret/URI on the first
    //      reveal only, then the code form. A wrong code re-renders the form WITHOUT the secret
    //      (repeated verify failures must not fish it back out).
    //   3. Enrolled — status + Regenerate + Disable, with a one-time recovery-code reveal.
    const std::string& username = session.username;
    security_render::MfaView view;
    view.error_msg = error_msg;
    view.enforcement_mode = cfg_ ? cfg_->mfa_enforcement : "optional";
    view.enforcement_protects = mfa_enforcement_protects(view.enforcement_mode, session.role);

    auto* auth_db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
    if (!auth_db) {
        view.kind = security_render::MfaKind::kStoreUnavailable;
        return security_render::render_mfa(view);
    }
    // An IdP principal (oidc:/saml:/ad:) has no local two-factor and fails the strict username
    // check in mfa_status; say whose it is instead of printing "User not found".
    if (is_reserved_identity_prefix(username)) {
        view.kind = security_render::MfaKind::kSsoManaged;
        return security_render::render_mfa(view);
    }

    if (!enrollment_pending_for_verify.empty()) {
        view.kind = security_render::MfaKind::kProvisional;
        view.otpauth_uri = new_otpauth_uri;
        view.secret_b32 = new_secret_b32;
        // Server-rendered QR (issue #1232), empty on encode failure (text fallback still shows).
        if (!new_otpauth_uri.empty())
            view.qr_svg = otpauth_qr_svg(new_otpauth_uri);
        return security_render::render_mfa(view);
    }

    auto status_res = auth_db->mfa_status(username);
    if (!status_res) {
        // Read-only display path — the message must not misreport a store/decrypt failure
        // (SecretUnavailable/QueryFailed) as "user not found" (retry, don't panic).
        const bool store_unavailable = is_store_unavailable(status_res.error());
        if (store_unavailable && metrics_registry_) {
            metrics_registry_
                ->counter("yuzu_auth_secret_unavailable_total", {{"route", "mfa_enroll"}})
                .increment();
        }
        view.kind = store_unavailable ? security_render::MfaKind::kStatusUnavailable
                                      : security_render::MfaKind::kUserNotFound;
        return security_render::render_mfa(view);
    }
    const auto& status = *status_res;
    view.kind = status.enrolled ? security_render::MfaKind::kEnrolled
                                : security_render::MfaKind::kNotEnrolled;
    view.enrolled_at = status.enrolled_at;
    view.disabled_at = status.disabled_at;
    view.recovery_codes_remaining = static_cast<int>(status.recovery_codes_remaining);
    view.new_recovery_codes = new_recovery_codes;
    return security_render::render_mfa(view);
}

std::string SettingsRoutes::render_pending_fragment() {
    auto agents = auth_mgr_->list_pending_agents();
    return enrolment::render_pending(agents ? &*agents : nullptr);
}

std::string SettingsRoutes::render_auto_approve_fragment() {
    return enrolment::render_auto_approve(auto_approve_->list_rules(),
                                          auto_approve_->require_all());
}

std::string SettingsRoutes::render_tag_compliance_fragment() {
    const auto& categories = get_tag_categories();

    // Two bulk reads (ADR-0050 — the pre-migration version issued up to nine
    // queries per render: gaps + agents_with_tag per category twice over).
    // Dashboard render caller: a degraded read returns an explicit error
    // fragment rather than silently rendering "0 tagged / 0 missing" as if
    // the fleet were compliant.
    std::vector<std::pair<std::string, std::vector<std::string>>> gaps;
    std::unordered_map<std::string, int> tagged_count;
    size_t total_agents = 0;
    if (tag_store_) {
        auto gaps_res = tag_store_->get_compliance_gaps();
        auto values_res = tag_store_->get_values_for_keys(
            std::vector<std::string>(std::begin(kCategoryKeys), std::end(kCategoryKeys)));
        if (!gaps_res || !values_res) {
            return "<div class=\"note\">Tag store unavailable — tag-compliance data "
                   "cannot be read right now.</div>";
        }
        gaps = std::move(*gaps_res);
        std::unordered_set<std::string> seen;
        for (const auto& [aid, m] : gaps)
            seen.insert(aid);
        for (const auto& [aid, keys] : *values_res) {
            seen.insert(aid);
            for (const auto& [k, v] : keys)
                tagged_count[k]++;
        }
        total_agents = seen.size();
    }

    std::unordered_map<std::string, int> missing_count;
    for (const auto& [agent_id, missing] : gaps) {
        for (const auto& k : missing)
            missing_count[k]++;
    }

    std::vector<compliance_html::TagRow> rows;
    for (const auto& cat : categories) {
        compliance_html::TagRow row;
        row.key = std::string(cat.key);
        row.display_name = std::string(cat.display_name);
        row.tagged = tagged_count.count(row.key) ? tagged_count[row.key] : 0;
        row.missing = missing_count.count(row.key) ? missing_count[row.key] : 0;
        for (const auto& v : cat.allowed_values)
            row.allowed_values.emplace_back(v);
        rows.push_back(std::move(row));
    }
    return compliance_html::render_tag_compliance(rows, total_agents,
                                                  total_agents > 0 ? total_agents - gaps.size() : 0);
}

std::string SettingsRoutes::render_management_groups_fragment() {
    if (!mgmt_group_store_ || !mgmt_group_store_->is_open())
        return "<span class=\"muted\">Management group store not available</span>";

    // list_groups_checked (not the fail-soft list_groups()): a degraded read must not render as
    // "Total groups: 0" and an empty table, which an operator reads as "no groups" (and, after a
    // create or delete re-renders this fragment, as "the group I just made is gone").
    auto groups_read = mgmt_group_store_->list_groups_checked();
    if (!groups_read)
        return "<span class=\"muted\">Management groups could not be read just now (the store "
               "is degraded). Reload to try again.</span>";
    auto groups = std::move(*groups_read);

    // One GROUP BY read for every member count (and the total): the fail-soft count_members()
    // and count_all_members() answer 0 on a degrade, which would read as "no members".
    const auto counts_read = mgmt_group_store_->count_members_by_group_checked();
    if (!counts_read)
        return "<span class=\"muted\">Management groups could not be read just now (the store "
               "is degraded). Reload to try again.</span>";
    const auto& member_counts = *counts_read;
    std::size_t total_memberships = 0;
    for (const auto& [group_id, n] : member_counts)
        total_memberships += n;

    std::unordered_map<std::string, std::vector<const ManagementGroup*>> children_map;
    std::vector<const ManagementGroup*> roots;
    for (const auto& g : groups) {
        if (g.parent_id.empty())
            roots.push_back(&g);
        else
            children_map[g.parent_id].push_back(&g);
    }

    std::sort(roots.begin(), roots.end(), [](const ManagementGroup* a, const ManagementGroup* b) {
        if (a->id == ManagementGroupStore::kRootGroupId)
            return true;
        if (b->id == ManagementGroupStore::kRootGroupId)
            return false;
        return a->name < b->name;
    });

    std::string html;

    html += "<div class=\"hint\" style=\"margin-bottom:0.75rem\">"
            "Total groups: " +
            std::to_string(groups.size()) +
            " &middot; Total memberships: " + std::to_string(total_memberships) + "</div>";

    html += "<table class=\"user-table\">"
            "<thead><tr>"
            "<th>Group</th>"
            "<th>Type</th>"
            "<th>Members</th>"
            "<th>Actions</th>"
            "</tr></thead><tbody>";

    std::function<void(const ManagementGroup*, int)> render_node = [&](const ManagementGroup* g,
                                                                       int depth) {
        const auto count_it = member_counts.find(g->id);
        const std::size_t member_count = count_it == member_counts.end() ? 0 : count_it->second;
        bool is_root = (g->id == ManagementGroupStore::kRootGroupId);

        std::string indent;
        for (int i = 0; i < depth; ++i)
            indent += "&nbsp;&nbsp;&nbsp;&nbsp;";
        if (depth > 0)
            indent += "<span class=\"muted\">&boxur;</span> ";

        std::string name_style = is_root ? "font-weight:600" : "";
        std::string type_badge;
        if (g->membership_type == "dynamic") {
            type_badge = "<span class=\"role-badge role-admin\">dynamic</span>";
        } else {
            type_badge = "<span class=\"role-badge\">static</span>";
        }

        html += "<tr>";
        html += "<td>" + indent + "<span style=\"" + name_style + "\">" + html_escape(g->name) +
                "</span></td>";
        html += "<td>" + type_badge + "</td>";
        html += "<td>" + std::to_string(member_count) + "</td>";
        html += "<td>";
        if (!is_root) {
            html += "<button class=\"btn btn-danger btn-sm\" "
                    "hx-delete=\"/api/settings/management-groups/" +
                    html_escape(g->id) +
                    "\" "
                    "hx-target=\"#mgmt-groups-section\" "
                    "hx-confirm=\"Delete group '" +
                    html_escape(g->name) +
                    "' and all children?\">Delete</button>";
        }
        html += "</td></tr>";

        auto it = children_map.find(g->id);
        if (it != children_map.end()) {
            auto sorted_children = it->second;
            std::sort(sorted_children.begin(), sorted_children.end(),
                      [](const ManagementGroup* a, const ManagementGroup* b) {
                          return a->name < b->name;
                      });
            for (const auto* child : sorted_children)
                render_node(child, depth + 1);
        }
    };

    for (const auto* root : roots)
        render_node(root, 0);

    html += "</tbody></table>";

    html += "<div style=\"margin-top:0.75rem\">"
            "<details><summary style=\"cursor:pointer;color:var(--primary)\">"
            "Create group</summary>"
            "<form class=\"add-user-form\" hx-post=\"/api/settings/management-groups\" "
            "hx-target=\"#mgmt-groups-section\" "
            "hx-swap=\"innerHTML\">"
            "<div class=\"mini-field\"><label>Name</label>"
            "<input type=\"text\" name=\"name\" required></div>"
            "<div class=\"mini-field\"><label>Parent</label>"
            "<select name=\"parent_id\">"
            "<option value=\"\">— root —</option>";
    for (const auto& g : groups) {
        html += "<option value=\"" + html_escape(g.id) + "\">" + html_escape(g.name) + "</option>";
    }
    html += "</select></div>"
            "<div class=\"mini-field\"><label>Type</label>"
            "<select name=\"membership_type\">"
            "<option value=\"static\">static</option>"
            "<option value=\"dynamic\">dynamic</option>"
            "</select></div>"
            "<button type=\"submit\" class=\"btn btn-secondary\">Create</button>"
            "</form></details></div>";

    return html;
}

std::string SettingsRoutes::render_updates_fragment() {
    std::string html;

    std::string ota_cls = cfg_->ota_enabled ? "role-badge role-ok" : "role-badge";
    std::string ota_text = cfg_->ota_enabled ? "Enabled" : "Disabled";
    html += "<div class=\"form-row\">"
            "  <label>OTA Updates</label>"
            "  <span class=\"" +
            ota_cls + "\">" + ota_text +
            "</span>"
            "</div>";

    std::string update_dir_str = cfg_->update_dir.empty() ? std::string("(default)")
                                                          : html_escape(cfg_->update_dir.string());
    html += "<div class=\"form-row\" style=\"margin-bottom:1rem\">"
            "  <label>Update Directory</label>"
            "  <span class=\"file-name\">" +
            update_dir_str +
            "</span>"
            "</div>";

    if (!update_registry_) {
        // OTA is ON by default (opt-out via --no-ota / --update-dir not
        // writable); there is no --ota-enabled flag to tell the operator to
        // pass. Reaching here means it was explicitly disabled.
        html += "<span class=\"muted\">OTA updates are disabled "
                "(start the server without <code>--no-ota</code> to "
                "enable).</span>";
        return html;
    }

    auto packages = update_registry_->list_packages();

    // Fleet version summary — use the callback to avoid incomplete-type dep
    if (agents_json_fn_) {
        auto agents_json_str = agents_json_fn_();
        std::unordered_map<std::string, int> version_counts;
        try {
            auto arr = nlohmann::json::parse(agents_json_str);
            for (const auto& a : arr) {
                auto v = a.value("agent_version", std::string("unknown"));
                version_counts[v]++;
            }
        } catch (...) {}

        if (!version_counts.empty()) {
            html += "<div class=\"note\" style=\"margin-bottom:1rem\">"
                    "<div class=\"sub-head\" style=\"margin-top:0\">Fleet versions</div>";
            for (const auto& [ver, cnt] : version_counts) {
                html += "<span style=\"display:inline-block;margin-right:1rem\"><code>" +
                        html_escape(ver) + "</code> &times; " + std::to_string(cnt) + "</span>";
            }
            html += "</div>";
        }
    }

    html += "<table class=\"user-table\">"
            "<thead><tr><th>Platform</th><th>Arch</th><th>Version</th>"
            "<th>Size</th><th>Signed</th><th>Rollout</th><th>Mandatory</th><th></th>"
            "</tr></thead>"
            "<tbody>";

    if (packages.empty()) {
        html += "<tr><td colspan=\"8\" class=\"muted\">"
                "No update packages uploaded</td></tr>";
    } else {
        for (const auto& pkg : packages) {
            auto size_str = pkg.file_size < 1024 * 1024
                                ? std::to_string(pkg.file_size / 1024) + " KB"
                                : std::to_string(pkg.file_size / (1024 * 1024)) + " MB";
            // The same decision the Signed column makes, read once and handed to the rollout
            // confirm (data-signed) so the confirm cannot disagree with the pill.
            const bool sig_served =
                signature_sidecar_outcome(update_registry_->signature_path(pkg)) ==
                SidecarOutcome::kServed;
            const bool sig_covers =
                sig_served && signature_sidecar_covers_binary(update_registry_->binary_path(pkg),
                                                              update_registry_->signature_path(pkg));

            // platform/arch/version are operator-uploaded path segments: encode
            // each, and offer no rollout/delete URL when one is empty or only
            // `.`/`..` (a browser collapses a dot segment).
            const bool pkg_actionable = path_segment_ok(pkg.platform) &&
                                        path_segment_ok(pkg.arch) && path_segment_ok(pkg.version);
            std::string rollout_cell;
            std::string delete_cell;
            if (pkg_actionable) {
                const std::string pkg_path = url_path_segment(pkg.platform) + "/" +
                                             url_path_segment(pkg.arch) + "/" +
                                             url_path_segment(pkg.version);
                // A whole-number text input (digits 0 to 100 only: a number input also
                // accepts 1e2, which stoi reads as 1), required and prefilled with the row's
                // current value: a blank or non-numeric rollout_pct is read as 100 by the
                // handler, so an empty box must never be submittable. data-* feed the page's
                // confirm listener.
                rollout_cell =
                    "<form style=\"display:flex;align-items:center;gap:0.4rem\" "
                    "hx-post=\"/api/settings/updates/" +
                    pkg_path +
                    "/rollout\" "
                    "hx-target=\"#updates-section\" hx-swap=\"innerHTML\" "
                    "data-confirm=\"rollout\" data-signed=\"" +
                    std::string(sig_covers ? "yes" : "no") + "\" data-mandatory=\"" +
                    std::string(pkg.mandatory ? "yes" : "no") +
                    "\">"
                    "<input type=\"text\" inputmode=\"numeric\" name=\"rollout_pct\" "
                    "pattern=\"(100|[1-9]?[0-9])\" required value=\"" +
                    std::to_string(pkg.rollout_pct) +
                    "\" style=\"width:72px\" "
                    "aria-label=\"Offered to this percentage of devices\">"
                    "<span class=\"hint\">% of devices</span>"
                    "<button class=\"btn btn-secondary\" type=\"submit\">Set</button>"
                    "</form>";
                delete_cell = "<button class=\"btn btn-danger\" "
                              "hx-delete=\"/api/settings/updates/" +
                              pkg_path +
                              "\" "
                              "hx-target=\"#updates-section\" hx-swap=\"innerHTML\" "
                              "hx-confirm=\"Delete update package " +
                              html_escape(pkg.version) + " for " + html_escape(pkg.platform) +
                              "/" + html_escape(pkg.arch) +
                              "?\""
                              ">Delete</button>";
            } else {
                rollout_cell = delete_cell =
                    "<span class=\"muted\">identifier not supported for actions</span>";
            }

            // data-* feed the page's confirm listener (replace detection on upload, from -> to
            // on rollout); nothing is read from them on /settings, which has no listener.
            html += "<tr data-platform=\"" + html_escape(pkg.platform) + "\" data-arch=\"" +
                    html_escape(pkg.arch) + "\" data-version=\"" + html_escape(pkg.version) +
                    "\" data-rollout=\"" + std::to_string(pkg.rollout_pct) + "\">"
                    "<td>" +
                    html_escape(pkg.platform) +
                    "</td>"
                    "<td>" +
                    html_escape(pkg.arch) +
                    "</td>"
                    "<td><code>" +
                    html_escape(pkg.version) +
                    "</code></td>"
                    "<td>" +
                    size_str +
                    "</td>"
                    // Read from disk, not from a stored flag: the sidecar is the
                    // artifact an agent is actually served, so this shows what the
                    // fleet will see rather than what the upload intended. Without
                    // it an operator has no way to tell a signed package from an
                    // unsigned one short of reading server logs.
                    "<td>" +
                    // The SAME decision CheckForUpdate makes, not just exists():
                    // an over-cap, unreadable or zero-byte sidecar is present on
                    // disk but served as UNSIGNED, so exists() alone would tell
                    // the operator "signed" while every agent is told otherwise —
                    // the one thing this column exists to prevent.
                    (sig_served
                         // A served signature that CANNOT cover the binary beside
                         // it gets its own state. Reporting it as "signed" is the
                         // worst of the three: the docs nominate this column as
                         // the confirmation check, so the operator reads success
                         // while every anchored agent refuses the package.
                         ? (sig_covers
                                ? std::string("<span class=\"role-badge role-ok\" "
                                              "title=\"A detached signature is stored "
                                              "for this package\">signed</span>")
                                : std::string(
                                      "<span class=\"role-badge role-warn\" title=\"The stored "
                                      "signature is NEWER than the binary beside it, so it "
                                      "cannot be confirmed to cover it. Usually an upload that "
                                      "did not complete; a restore that did not preserve "
                                      "timestamps looks the same. Agents refuse a signature "
                                      "that does not verify, in both modes. Re-upload the "
                                      "binary and its signature together to clear "
                                      "it.\">signature mismatch</span>"))
                         : std::string("<span class=\"role-badge\" title=\"No usable "
                                       "signature is being served: either none is stored, or "
                                       "the stored one is unreadable, empty or over the size "
                                       "cap (see the server log). Agents running "
                                       "--update-require-signature will refuse this "
                                       "package.\">unsigned</span>")) +
                    "</td>"
                    "<td>" +
                    rollout_cell +
                    "</td>"
                    "<td>" +
                    std::string(pkg.mandatory ? "Yes" : "No") +
                    "</td>"
                    "<td>" +
                    delete_cell + "</td></tr>";
        }
    }

    html += "</tbody></table>";

    // #5572 follow-up (security-guardian Gate 2) — the class belongs on the
    // <form> itself, not a wrapping <div>: a wrapping div isn't the flex
    // container (the <form>'s own inline `display:flex` is), so
    // `.add-user-form`'s `flex-wrap: wrap` never reached the row it was
    // meant to protect. It worked anyway, by coincidence — the row fits
    // today purely from the `min-width:0`/`max-width:260px` compression —
    // but a future wider row would silently overflow again. Matching the
    // other `.add-user-form` consumers (add-user, enrollment-token,
    // api-token, engine-principal: class on the <form>, no div wrapper, no
    // duplicated inline flex properties) makes `flex-wrap` real here too.
    html += "<form class=\"add-user-form\" hx-post=\"/api/settings/updates/upload\" "
            "hx-target=\"#updates-section\" hx-swap=\"innerHTML\" "
            "hx-encoding=\"multipart/form-data\" "
            "data-confirm=\"ota-upload\" "
            "style=\"width:100%\">"
            "<div class=\"mini-field\">"
            "<label>Platform</label>"
            "<select name=\"platform\" style=\"width:100px\">"
            "<option value=\"windows\">Windows</option>"
            "<option value=\"linux\">Linux</option>"
            "<option value=\"darwin\">macOS</option>"
            "</select></div>"
            "<div class=\"mini-field\">"
            "<label>Arch</label>"
            "<select name=\"arch\" style=\"width:100px\">"
            "<option value=\"x86_64\">x86_64</option>"
            "<option value=\"aarch64\">aarch64</option>"
            "</select></div>"
            "<div class=\"mini-field\">"
            "<label>Binary</label>"
            "<input type=\"file\" name=\"file\" required>"
            "<span class=\"hint\">The file name becomes the version. A name ending in .sig is "
            "not accepted. The name identifies the file across all platforms and "
            "architectures.</span></div>"
            // Optional detached CMS signature (#416/#3807). Without this input
            // the documented signing workflow is unreachable from the UI and an
            // operator would ship an unsigned package believing it signed.
            // `mini-field`, matching every sibling in this inline row — `form-row`
            // is the stacked full-width variant and breaks the row's layout.
            "<div class=\"mini-field\">"
            "<label>Signature <span class=\"muted\">(optional, .sig)</span></label>"
            // No accept filter: ".sig" is only convention — ".p7s" and ".pem" are
            // common names for the same detached CMS blob, and filtering the picker
            // to one suffix hides the operator's actual file.
            "<input type=\"file\" name=\"signature\">"
            "<span class=\"hint\">PEM CMS block, up to 64 KB.</span></div>"
            "<div class=\"mini-field\">"
            "<label>Rollout %</label>"
            "<input type=\"text\" inputmode=\"numeric\" name=\"rollout_pct\" "
            "pattern=\"(100|[1-9]?[0-9])\" required value=\"100\" style=\"width:72px\">"
            "<span class=\"hint\">0 to 100. Offered to this share of devices, chosen by device "
            "identity.</span></div>"
            "<div class=\"mini-field\" style=\"display:flex;align-items:center;gap:0.3rem\">"
            "<label>Mandatory</label>"
            "<input type=\"checkbox\" name=\"mandatory\" value=\"true\"></div>"
            "<button class=\"btn btn-primary\" type=\"submit\">Upload</button>"
            "</form>"
            "<div class=\"feedback\" id=\"updates-feedback\"></div>";

    return html;
}

std::string SettingsRoutes::render_gateway_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/gateway formats the SAME
    // JSON as its response body instead of re-deriving these fields.
    // The markup lives in integrations_render.cpp (pure, on yuzu.css classes) so this
    // fragment looks the same on /settings/integrations and on the monolith.
    auto count = gateway_session_count_fn_ ? gateway_session_count_fn_() : 0;
    const auto v = settings_model::build_gateway_settings(*cfg_, gateway_enabled_, count);
    integrations::GatewayView view;
    view.enabled = v.at("enabled").get<bool>();
    view.listen_address = v.at("listen_address").get<std::string>();
    view.gateway_mode = v.at("gateway_mode").get<bool>();
    view.active_sessions = v.at("active_sessions").get<std::int64_t>();
    return integrations::render_gateway_panel(view);
}

std::string SettingsRoutes::render_https_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/https formats the SAME
    // JSON as its response body instead of re-deriving these fields.
    const auto v = settings_model::build_https_settings(*cfg_);
    security_render::HttpsView view;
    view.enabled = v.at("enabled").get<bool>();
    view.port = v.at("port").get<int>();
    view.cert_path = v.at("cert_path").get<std::string>();
    view.key_path = v.at("key_path").get<std::string>();
    view.redirect = v.at("redirect").get<bool>();
    return security_render::render_https(view);
}

std::string SettingsRoutes::render_analytics_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/analytics formats the
    // SAME JSON as its response body instead of re-deriving these fields.
    // SECURITY FIX (#4028 Evidence): the ClickHouse URL is now sanitized of
    // embedded userinfo credentials by the builder before it ever reaches
    // this renderer — previously this fragment rendered cfg_->clickhouse_url
    // verbatim, leaking a credential embedded in the URL even though the
    // separate clickhouse_password field was masked below.
    const auto v = settings_model::build_analytics_settings(*cfg_);

    std::string html;

    std::string status_cls = v.at("enabled").get<bool>() ? "role-badge role-ok" : "role-badge";
    std::string status_text = v.at("enabled").get<bool>() ? "Enabled" : "Disabled";

    html += "<div class=\"form-row\">"
            "  <label>Analytics</label>"
            "  <span class=\"" + status_cls + "\">" + status_text +
            "</span>"
            "</div>";

    html += "<div class=\"form-row\">"
            "  <label>Drain Interval</label>"
            "  <code>" +
            std::to_string(v.at("drain_interval_seconds").get<int>()) +
            "s</code>"
            "</div>";

    html += "<div class=\"form-row\">"
            "  <label>Batch Size</label>"
            "  <code>" +
            std::to_string(v.at("batch_size").get<int>()) +
            "</code>"
            "</div>";

    bool ch_configured = v.at("clickhouse_configured").get<bool>();
    std::string ch_cls = ch_configured ? "file-name" : "role-badge";
    std::string ch_text =
        ch_configured ? html_escape(v.at("clickhouse_url").get<std::string>()) : "Not configured";

    html +=
        "<div style=\"margin-top:0.75rem;padding-top:0.75rem;border-top:1px solid var(--line)\">"
        "<div class=\"sub-head\" style=\"margin-top:0\">"
        "ClickHouse integration</div>";
    html += "<div class=\"form-row\">"
            "  <label>URL</label>"
            "  <span class=\"" + ch_cls + "\">" + ch_text +
            "</span>"
            "</div>";
    if (ch_configured) {
        html += "<div class=\"form-row\">"
                "  <label>Database</label>"
                "  <code>" +
                html_escape(v.at("clickhouse_database").get<std::string>()) +
                "</code>"
                "</div>";
        html += "<div class=\"form-row\">"
                "  <label>Table</label>"
                "  <code>" +
                html_escape(v.at("clickhouse_table").get<std::string>()) +
                "</code>"
                "</div>";
        std::string username = v.at("clickhouse_username").get<std::string>();
        html += "<div class=\"form-row\">"
                "  <label>Username</label>"
                "  <code>" +
                (username.empty() ? std::string("(default)") : html_escape(username)) +
                "</code></div>";
        html += "<div class=\"form-row\">"
                "  <label>Password</label>"
                "  <span class=\"muted\">" +
                (v.at("clickhouse_password_set").get<bool>() ? std::string("********")
                                                              : std::string("(not set)")) +
                "</span></div>";
    }
    html += "</div>";

    std::string jsonl = v.at("jsonl_export_path").get<std::string>();
    std::string jsonl_path = jsonl.empty() ? "Not configured" : html_escape(jsonl);
    html += "<div class=\"form-row\" style=\"margin-top:0.5rem\">"
            "  <label>JSONL Export</label>"
            "  <span class=\"file-name\">" +
            jsonl_path +
            "</span>"
            "</div>";

    return html;
}

nlohmann::json SettingsRoutes::retention_view() const {
    return settings_model::build_data_retention_settings(
        *cfg_, retention_enforced_fn_ ? retention_enforced_fn_()
                                      : settings_model::RetentionEnforced{});
}

std::string SettingsRoutes::render_data_retention_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/data-retention formats
    // the SAME JSON as its response body instead of re-deriving these fields.
    return settings_model::render_retention_table(retention_view());
}

namespace {

// Page-local rules for the DEX settings tabs' form bodies: `.dxa*` for the three alert panels
// and `.dxs*` for the Scoring tab's form, one style block shared by both tabs. The sub-nav's own
// style block (dex_fragment_style) carries the DEX shell rules. Tokens only; one rule per line
// source, joined to one line.
const char* const kDexAlertsCss = R"CSS(
.dxa{margin-top:16px}
.dxa .form{gap:12px}
.dxa .btns{padding:0}
.dxa .fld input{max-width:14rem}
.dxa-intro{margin:0;color:var(--mut)}
.dxa details{border-top:1px solid var(--line)}
.dxa summary{cursor:pointer;padding:10px 16px;font-weight:500;color:var(--ink2)}
.dxa .grp{padding:2px 16px 12px 32px}
.dxa .chk{display:flex;gap:8px;align-items:baseline;padding:3px 0}
.dxa .chk code{color:var(--mut);font-size:12.5px}
.dxa .pb p{margin:0 0 8px}
.dxa .pb p:last-child{margin-bottom:0}
.dxs{margin-top:16px}
.dxs .grp{border:0;margin:0 0 14px;padding:0}
.dxs legend{font-weight:500;color:var(--ink2);padding:0 0 4px}
.dxs .fld input{max-width:14rem}
.dxs .err{display:block;margin-top:4px;color:var(--bad);font-size:12.5px}
.dxs input[aria-invalid=true],.dxs fieldset[data-invalid="1"]{border-color:var(--bad)}
.dxs details.ovr{border-top:1px solid var(--line)}
.dxs details.ovr summary{cursor:pointer;padding:8px 0;color:var(--ink2)}
.dxs .chk{display:flex;gap:8px;align-items:baseline;padding:3px 0}
.dxs .btns{padding:0}
)CSS";

std::string dex_alerts_style() {
    static const std::string css = [] {
        std::string s = kDexAlertsCss;
        std::erase(s, '\n');
        return "<style>" + s + "</style>";
    }();
    return css;
}

} // namespace

// The form body only. This is what every DEX-alert POST answers with and what
// the forms swap into #dex-alerts-section, so a save never re-renders the DEX
// sub-nav or the role note around it (GET /fragments/dex/alerts adds those).
std::string SettingsRoutes::render_dex_alerts_fragment() {
    if (!runtime_config_store_ || !runtime_config_store_->is_open())
        return "<div class=\"note warn\"><b>Config store unavailable.</b> Alert settings cannot be "
               "read or saved until the server's runtime-config store is open. Check server "
               "/healthz.</div>";

    // Current state straight from runtime_config (the single source of truth;
    // the live router/detector were fed the same values via the apply fn).
    // Defaults derive from BlastRadiusConfig{} so the form can never drift from
    // the struct defaults the POST clamp + update_alert_shape use (gov N1).
    const BlastRadiusConfig kBlastDefaults{};
    std::string min_dev = std::to_string(kBlastDefaults.min_devices);
    std::string win_s = std::to_string(kBlastDefaults.window_seconds);
    std::string cool_s = std::to_string(kBlastDefaults.cooldown_seconds);
    const auto routed = parse_routed_types(runtime_config_store_->get_value("dex_alert_routing"));
    auto v = runtime_config_store_->get_value("dex_blast_min_devices");
    if (!v.empty()) min_dev = v;
    v = runtime_config_store_->get_value("dex_blast_window_seconds");
    if (!v.empty()) win_s = v;
    v = runtime_config_store_->get_value("dex_blast_cooldown_seconds");
    if (!v.empty()) cool_s = v;
    // F2a PR3: empty = cohort export disabled (the default).
    const std::string export_key = runtime_config_store_->get_value("dex_cohort_export_key");

    std::string html;
    html += "<p class=\"dxa-intro\">Route DEX reliability signals to operator notifications and "
            "the <code>dex.signal</code> webhook event, and tune the fleet blast-radius incident "
            "thresholds. Changes apply immediately.</p>";

    // -- Blast-radius alert shape ---------------------------------------------
    html += "<section class=\"panel dxa\"><div class=\"hd\"><h2>Fleet blast-radius thresholds</h2>"
            "</div><form class=\"form\" hx-post=\"/api/settings/dex-alerts/blast\" "
            "hx-target=\"#dex-alerts-section\" hx-swap=\"innerHTML\"><div class=\"row2\">";
    auto num_fld = [&](const char* label, const char* name, const std::string& value,
                       int lo, int hi, const char* hint) {
        html += "<div class=\"fld\"><label for=\"dxa-" + std::string(name) + "\">" +
                std::string(label) + "</label><input class=\"in\" id=\"dxa-" + name +
                "\" type=\"number\" name=\"" + name + "\" min=\"" + std::to_string(lo) +
                "\" max=\"" + std::to_string(hi) + "\" value=\"" + html_escape(value) +
                "\"><span class=\"hint\">" + hint + "</span></div>";
    };
    num_fld("Min devices", "min_devices", min_dev, 2, 100000,
            "Distinct devices that make an incident, 2 to 100000.");
    num_fld("Window (seconds)", "window_seconds", win_s, 60, 86400,
            "Sliding window, 60 to 86400.");
    num_fld("Cooldown (seconds)", "cooldown_seconds", cool_s, 0, 7 * 86400,
            "Per-incident re-alert suppression, 0 to 604800.");
    html += "</div><p class=\"hint\">A value outside its range is clamped to the nearest limit "
            "when you save, not rejected; the form shows the stored value afterwards.</p>"
            "<div class=\"btns\"><button type=\"submit\" class=\"btn btn-secondary\">"
            "Save thresholds</button></div></form></section>";

    // -- Cohort metrics export (F2a PR3 - Grafana) ----------------------------
    // hx-confirm is a plain attribute (no script, no hx-on): the prompt appears on
    // every save of this form because the stored key is what becomes a label, and
    // an empty key (export off) is covered by the same copy.
    html += "<section class=\"panel dxa\"><div class=\"hd\"><h2>Cohort metrics export key</h2>"
            "<div class=\"end\"><span class=\"pill " +
            std::string(export_key.empty() ? "idle" : "warn") + "\">" +
            (export_key.empty() ? "Export off" : "Export on") + "</span></div></div>"
            "<div class=\"pb\"><p>When a tag key is set, per-cohort fleet performance gauges "
            "(<code>yuzu_fleet_perf_cohort_*</code>) are exported on /metrics for that key's "
            "cohorts: top 50 by population, the one-device statistical floor (an empty cohort is withheld), and a "
            "<code>_clipped</code> gauge that makes any capping visible. Empty disables the "
            "export (the default). Fleet-level gauges are always exported.</p>"
            "<p><b>The key's tag values become Prometheus labels</b> visible to whatever scrapes "
            "/metrics. Choose keys whose values are non-sensitive organizational identifiers "
            "(hardware model, image name), never personnel-relevant strings.</p></div>"
            "<form class=\"form\" hx-post=\"/api/settings/dex-alerts/cohort-export\" "
            "hx-target=\"#dex-alerts-section\" hx-swap=\"innerHTML\" "
            "hx-confirm=\"Save the cohort export key? A non-empty key exposes that tag's values "
            "as Prometheus labels to everything that scrapes /metrics. An empty key turns the "
            "export off.\">"
            "<div class=\"fld\"><label for=\"dxa-export_key\">Export tag key</label>"
            "<input class=\"in mono\" id=\"dxa-export_key\" type=\"text\" name=\"export_key\" "
            "maxlength=\"64\" value=\"" + html_escape(export_key) +
            "\" placeholder=\"e.g. model\"><span class=\"hint\">Letters, digits and "
            "<code>_ . : -</code>, up to 64 characters. Empty turns the export off.</span></div>"
            "<div class=\"btns\"><button type=\"submit\" class=\"btn btn-secondary\">"
            "Save export key</button></div></form></section>";

    // -- Per-signal routing ---------------------------------------------------
    html += "<section class=\"panel dxa\"><div class=\"hd\"><h2>Per-signal alerts</h2></div>"
            "<div class=\"pb\"><p>A routed signal raises an operator notification and fires the "
            "<code>dex.signal</code> webhook event, once per device per hour. Nothing is routed "
            "by default; blast-radius incidents always alert.</p></div>"
            "<form class=\"form\" hx-post=\"/api/settings/dex-alerts/routing\" "
            "hx-target=\"#dex-alerts-section\" hx-swap=\"innerHTML\">";
    std::unordered_set<std::string> known;
    for (const auto& g : dex_signal_groups()) {
        // A family opens when any member is routed, so the current state is
        // visible without expanding every group.
        bool any_routed = false;
        for (const char* t : g.types)
            if (routed.count(t)) any_routed = true;
        html += std::string("<details") + (any_routed ? " open" : "") + "><summary>" +
                html_escape(g.name) + "</summary><div class=\"grp\">";
        for (const char* t : g.types) {
            known.insert(t);
            html += std::string("<label class=\"chk\"><input type=\"checkbox\" name=\"types\" "
                                "value=\"") +
                    html_escape(t) + "\"" + (routed.count(t) > 0 ? " checked" : "") + "> " +
                    html_escape(dex_signal_label(t)) + " <code>" + html_escape(t) +
                    "</code></label>";
        }
        html += "</div></details>";
    }
    // Routed types no longer in the catalogue (config drift / newer-agent
    // types): keep them visible and clearable rather than silently sticky.
    std::string strays;
    for (const auto& t : routed)
        if (!known.count(t))
            strays += "<label class=\"chk\"><input type=\"checkbox\" name=\"types\" value=\"" +
                      html_escape(t) + "\" checked> <code>" + html_escape(t) + "</code></label>";
    if (!strays.empty())
        html += "<details open><summary>Other routed types</summary><div class=\"grp\">" +
                strays + "</div></details>";
    html += "<div class=\"btns\"><button type=\"submit\" class=\"btn btn-secondary\">"
            "Save routing</button></div></form></section>";
    return html;
}

namespace {

// Policy in force from the writer's own reader (the one the REST GET reads); an exception from
// the injected reader is an unreadable store.
std::expected<DexPolicyInForce, std::string> dex_scoring_in_force(const DexScorePolicyWriteDeps& d) {
    try {
        const auto stored = d.read_stored();
        if (!stored)
            return std::unexpected(stored.error());
        return dex_policy_in_force_from_stored(*stored);
    } catch (const std::exception& e) {
        return std::unexpected(std::string("read threw: ") + e.what());
    }
}

constexpr const char* kDexScoringUnavailable =
    "<div class=\"note warn\"><b>Config store unavailable.</b> The score policy cannot be read or "
    "saved until the server's runtime-config store is open. Check server /healthz.</div>";

const char* dex_scoring_refusal_token(DexScorePolicyWriteStatus s) {
    switch (s) {
    case DexScorePolicyWriteStatus::Ok: return "";
    case DexScorePolicyWriteStatus::IfMatchMissing: return "if_match_missing";
    case DexScorePolicyWriteStatus::IfMatchMalformed: return "if_match_malformed";
    case DexScorePolicyWriteStatus::Stale: return "stale";
    case DexScorePolicyWriteStatus::Invalid: return "invalid";
    case DexScorePolicyWriteStatus::WriterBusy: return "writer_busy";
    case DexScorePolicyWriteStatus::StoreUnavailable: return "store_unavailable";
    case DexScorePolicyWriteStatus::OutcomeUnknown: return "outcome_unknown";
    case DexScorePolicyWriteStatus::AuditUnavailable: return "audit_unavailable";
    }
    return "invalid";
}

// Fixed text only: the toast never carries the validator's message or any submitted value.
// Every status is listed (no default:), so a tenth one fails the build's -Wswitch rather than
// silently reading "try again shortly". OutcomeUnknown must not say "not saved": the writer's
// contract (dex_score_policy_writer.hpp) is that it never claims the policy was left as it was.
const char* dex_scoring_refusal_toast(DexScorePolicyWriteStatus s) {
    switch (s) {
    case DexScorePolicyWriteStatus::Ok: return "";
    case DexScorePolicyWriteStatus::Invalid: return "Score policy not saved: fix the marked field";
    case DexScorePolicyWriteStatus::Stale: return "Score policy not saved: changed by someone else";
    case DexScorePolicyWriteStatus::IfMatchMissing:
    case DexScorePolicyWriteStatus::IfMatchMalformed:
        return "Score policy not saved: reload and try again";
    case DexScorePolicyWriteStatus::AuditUnavailable:
        return "Score policy not saved: audit unavailable, try again shortly";
    case DexScorePolicyWriteStatus::WriterBusy:
    case DexScorePolicyWriteStatus::StoreUnavailable:
        return "Score policy not saved: try again shortly";
    case DexScorePolicyWriteStatus::OutcomeUnknown:
        return "Save not confirmed: reload and check the policy in force";
    }
    return "Score policy not saved: try again shortly";
}

// The application names a Scoring render offers as image suggestions: none from a degraded model.
std::vector<std::string> dex_scoring_subjects(const DexAppsModel& m) {
    std::vector<std::string> out;
    if (!m.degraded)
        for (const auto& a : m.apps)
            out.push_back(a.subject);
    return out;
}

std::string dex_scoring_toast(const char* message, const char* level) {
    return nlohmann::json{{"showToast", {{"message", message}, {"level", level}}}}.dump();
}

} // namespace

std::string SettingsRoutes::render_dex_scoring_section(
    const DexPolicyInForce& in_force, bool editable, const std::string& if_match,
    const DexFormValues* posted, std::optional<DexFormError> error,
    std::optional<DexTierPreview> preview, const std::string& refused,
    const std::vector<std::string>* suggestions) {
    DexScoringView v;
    v.values = posted ? *posted : dex_form_values(in_force.policy);
    v.revision = in_force.revision;
    v.if_match = if_match;
    v.source = in_force.source;
    v.fault = in_force.fault;
    v.editable = editable;
    v.error = std::move(error);
    v.preview = std::move(preview);
    v.refused = refused;
    if (suggestions)
        v.suggestions = *suggestions;
    else if (editable && refused != "stale" && dex_apps_fn_)
        // Suggestions feed an input the page can use; a locked page (read-only, or a stale
        // refusal that disables every control) has none, so it does not pay an Apps read.
        v.suggestions = dex_scoring_subjects(dex_apps_fn_(std::nullopt));
    return yuzu::server::render_dex_scoring_section(v);
}

// POST /api/settings/dex-scoring/{save,preview,reset}. Every outcome answers the section BODY
// (swapped innerHTML), so no response nests a second #dex-scoring-section.
//
// DUAL ANSWER. The dashboard's htmx config swaps no 4xx/5xx body (static_js_bundle.cpp
// responseHandling), so a per-field refusal could never reach the page. A request carrying
// HX-Request therefore gets 200 with the body re-rendered, the error against its field and
// `data-refused=<reason>`, plus an error toast; any other caller gets the real status and the A4
// envelope, exactly as PUT/DELETE /api/v1/dex/score-policy answers it.
void SettingsRoutes::dex_scoring_post(const httplib::Request& req, httplib::Response& res,
                                      DexScorePolicyWriteRequest::Op op, bool dry_run) {
    const bool put = op == DexScorePolicyWriteRequest::Op::Put;
    const char* leaf = dry_run ? "preview" : (put ? "save" : "reset");
    // Authority (ADR-1005 Decision 4): REST PUT/DELETE gate Infrastructure:Write alone; this tab
    // and the MCP tools also gate GuaranteedState:Read (every answer carries application names).
    // Here: Infrastructure:Write first, then GuaranteedState:Read, both through the loud
    // perm_fn_. Never admin_fn_ (it bypasses RBAC, so the REST route's refusal could be written
    // around) and never read_perm on an action route (it is quiet for a cookie session).
    if (!perm_fn_(req, res, "Infrastructure", "Write"))
        return;
    if (!perm_fn_(req, res, "GuaranteedState", "Read"))
        return;
    const auto session = auth_fn_(req, res);
    if (!session)
        return;
    if (dex_score_policy_writer_ && !audit_as_session_fn_) {
        // The REST twin answers 500 for an unwired session writer (authenticate_for_session_audit):
        // an unwired audit identity is a misconfiguration, never "audit off" on a trust-boundary
        // write. server.cpp wires it unconditionally, so this guards a future caller or a test.
        spdlog::error("POST /api/settings/dex-scoring/{}: audit identity writer not configured; "
                      "refusing the request", leaf);
        res.status = 500;
        res.set_header("HX-Trigger", dex_scoring_toast("Score policy not saved: audit not configured",
                                                       "error"));
        res.set_content(detail::a4_error(res, "audit identity writer not configured"),
                        "application/json");
        return;
    }
    if (refuse_cross_site(req, res, *session, std::string("POST /api/settings/dex-scoring/") + leaf))
        return;
    if (!dex_score_policy_writer_ || !dex_score_policy_writer_->read_stored) {
        res.status = 503;
        res.set_header("HX-Trigger", dex_scoring_toast("Config store unavailable", "error"));
        res.set_content(detail::a4_error(res, "Config store unavailable"), "application/json");
        return;
    }
    const bool htmx = req.has_header("HX-Request");
    const auto pairs = dex_form_pairs(req.body);
    std::optional<std::string> if_match;
    for (const auto& [name, value] : pairs)
        if (name == "if_match")
            if_match = value;

    // The policy in force right now, for the panel; best effort (a refusal path).
    const auto current = dex_scoring_in_force(*dex_score_policy_writer_);
    const DexPolicyInForce shown = current ? *current : DexPolicyInForce{};
    const DexFormValues posted = dex_form_values(pairs);

    // A refusal answers per the dual answer above.
    const auto refuse = [&](const char* token, const char* toast, int status,
                            const std::string& field, std::string message,
                            std::optional<std::int64_t> retry_after_ms, std::string remediation) {
        if (htmx) {
            res.status = 200;
            // With the pre-apply read failed there is no policy to show: "Shipped defaults"
            // would be a false statement about the store, so the section is the unavailable note
            // and the toast names that, not a field the body does not mark.
            const char* const shown_toast = current ? toast : "Config store unavailable";
            res.set_header("HX-Trigger", dex_scoring_toast(shown_toast, "error"));
            res.set_content(
                current ? render_dex_scoring_section(shown, true,
                                                     if_match.value_or(shown.revision), &posted,
                                                     DexFormError{field, std::move(message)},
                                                     std::nullopt, token)
                        : std::string(kDexScoringUnavailable),
                "text/html; charset=utf-8");
            return;
        }
        res.status = status;
        res.set_content(detail::a4_error(res, message,
                                         {.retry_after_ms = retry_after_ms,
                                          .remediation = std::move(remediation)}),
                        "application/json");
    };

    DexScorePolicyWriteRequest rq;
    rq.op = op;
    if (dry_run)
        rq.dry_run = "true";
    rq.if_match = if_match;
    rq.actor = session->username;
    std::vector<int> row_of_override;
    if (put) {
        auto doc = dex_form_to_document(pairs);
        if (!doc) {
            refuse("invalid", dex_scoring_refusal_toast(DexScorePolicyWriteStatus::Invalid), 400,
                   doc.error().field, doc.error().message, std::nullopt, {});
            return;
        }
        rq.body = std::move(doc->text);
        row_of_override = std::move(doc->row_of_override);
    }

    DexScorePolicyWriteDeps deps = *dex_score_policy_writer_;
    // Stamped from the session this handler resolved, never re-resolved from the request. The
    // bool survives: a refused 'attempted' row is the writer's AuditUnavailable 503. A row that
    // did not persist also marks the response Sec-Audit-Failed, as the REST twin does through
    // emit_behavioral_audit (the writer's contract leaves that signal to the handler). The writer
    // lets at most one row fail per request (a failed 'attempted' row ends it), so the header
    // is set at most once.
    deps.audit = [this, &req, &res, &session,
                  role = auth::role_to_string(auth::effective_role(*session))](
                     std::string_view verb, std::string_view result,
                     const std::string& detail_json) {
        const bool persisted =
            audit_as_session_fn_(req, *session, role, std::string(verb), std::string(result),
                                 "RuntimeConfig", std::string(kDexScorePolicyKey), detail_json);
        if (!persisted)
            res.set_header("Sec-Audit-Failed", "true");
        return persisted;
    };

    const auto r = apply_dex_score_policy(rq, deps);
    if (r.status != DexScorePolicyWriteStatus::Ok) {
        std::string field = "document";
        std::string message = r.message;
        if (r.status == DexScorePolicyWriteStatus::Invalid && put) {
            // The writer reports the field only in its audit detail; the validator is pure and
            // deterministic over the same text, so asking it again yields the same field.
            if (const auto v = dex_score_policy_validate_text(rq.body); !v) {
                field = dex_form_remap_field(v.error().field, row_of_override);
                if (field != v.error().field && !v.error().field.empty()) {
                    // The message names the JSON path; name the submitted row instead.
                    for (std::size_t at = 0;
                         (at = message.find(v.error().field, at)) != std::string::npos;
                         at += field.size())
                        message.replace(at, v.error().field.size(), field);
                }
            }
        }
        refuse(dex_scoring_refusal_token(r.status), dex_scoring_refusal_toast(r.status),
               dex_score_policy_http_status(r.status), field, std::move(message), r.retry_after_ms,
               r.remediation);
        return;
    }

    if (dry_run) {
        // Nothing stored: keep the user's edits and the CURRENT revision (the REST ETag rule).
        DexTierPreview preview;
        preview.degraded = true;
        // The image suggestions come from the "now" model below (the same applications, whatever
        // the policy), so the render does not read the Apps model a third time.
        std::optional<std::vector<std::string>> subjects;
        // "Now" is scored under the revision this handler read (the one the form edits), through
        // the same explicit-policy path as the proposal, never under the provider's cache, which
        // can trail another replica's write by a refresh interval. If that read and the dry run's
        // own disagree, a write landed between them: unavailable is the honest answer.
        if (dex_apps_fn_ && current && current->revision == r.previous_revision) {
            const std::optional<DexPolicyInForce> now{*current};
            const auto now_model = dex_apps_fn_(now);
            preview = dex_tier_preview(now_model, dex_apps_fn_(r.in_force));
            subjects = dex_scoring_subjects(now_model);
        }
        res.set_header("HX-Trigger", dex_scoring_toast("Preview only: nothing saved", "success"));
        res.set_content(render_dex_scoring_section(shown, true, r.previous_revision, &posted,
                                                   std::nullopt, std::move(preview), "",
                                                   subjects ? &*subjects : nullptr),
                        "text/html; charset=utf-8");
        return;
    }
    res.set_header("HX-Trigger",
                   dex_scoring_toast(put ? "Score policy saved"
                                         : "Score policy reset to the shipped defaults",
                                     "success"));
    res.set_content(render_dex_scoring_section(r.in_force, true, r.in_force.revision, nullptr,
                                               std::nullopt, std::nullopt, ""),
                    "text/html; charset=utf-8");
}

std::string SettingsRoutes::render_mcp_fragment() {
    // #4028 — shared builder; GET /api/v1/settings/mcp formats the SAME
    // JSON as its response body instead of re-deriving these fields.
    // Markup and the form's one-value-per-field encoding: integrations_render.cpp.
    const auto v = settings_model::build_mcp_settings(*cfg_);
    integrations::McpView view;
    view.enabled = v.at("enabled").get<bool>();
    view.read_only = v.at("read_only").get<bool>();
    view.endpoint_url = v.at("endpoint_url").get<std::string>();
    return integrations::render_mcp_panel(view);
}

std::string SettingsRoutes::render_nvd_fragment() {
    std::string html;

    std::string status_cls = cfg_->nvd_sync_enabled ? "role-badge role-ok" : "role-badge";
    std::string status_text = cfg_->nvd_sync_enabled ? "Enabled" : "Disabled";

    html += "<div class=\"form-row\">"
            "  <label>NVD Sync</label>"
            "  <span class=\"" + status_cls + "\">" + status_text +
            "</span>"
            "</div>";

    html += "<div class=\"form-row\">"
            "  <label>Sync Interval</label>"
            "  <code>" +
            std::to_string(cfg_->nvd_sync_interval.count() / 3600) +
            " hours</code>"
            "</div>";

    html += "<div class=\"form-row\">"
            "  <label>API Key</label>"
            "  <span class=\"muted\">" +
            (cfg_->nvd_api_key.empty() ? std::string("Not configured (lower rate limits)")
                                       : std::string("Configured")) +
            "</span></div>";

    html += "<div class=\"form-row\">"
            "  <label>HTTP Proxy</label>"
            "  <span>" +
            (cfg_->nvd_proxy.empty()
                 ? std::string("<span class=\"muted\">None</span>")
                 : std::string("<code>") +
                       html_escape(settings_model::sanitize_url_userinfo(cfg_->nvd_proxy)) +
                       "</code>") +
            "</span></div>";

    if (!cfg_->nvd_sync_enabled) {
        html += "<p class=\"section-note\">"
                "Start the server without <code>--no-nvd-sync</code> (or unset "
                "<code>YUZU_NO_NVD_SYNC</code>) to enable CVE feed synchronization.</p>";
    }

    return html;
}

std::string SettingsRoutes::render_directory_fragment(const std::string& message,
                                                      bool message_is_error) {
    security_render::DirectoryView view;
    {
        // The save handler reassigns cfg_->oidc_* and the provider under the unique lock; read
        // the form values and the live provider state under the shared one.
        yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
        std::shared_lock lock(*oidc_mu_);
        view.issuer = cfg_->oidc_issuer;
        view.client_id = cfg_->oidc_client_id;
        view.redirect_uri = cfg_->oidc_redirect_uri;
        view.admin_group = cfg_->oidc_admin_group;
        view.secret_stored = !cfg_->oidc_client_secret.empty();
        view.skip_tls_verify = cfg_->oidc_skip_tls_verify;
        const bool configured = !cfg_->oidc_issuer.empty() && !cfg_->oidc_client_id.empty();
        const bool running = oidc_provider_ && *oidc_provider_ && (*oidc_provider_)->is_enabled();
        view.state = running      ? security_render::SsoState::kRunning
                     : configured ? security_render::SsoState::kSavedNotRunning
                                  : security_render::SsoState::kNotConfigured;
    }
    view.message = message;
    view.message_is_error = message_is_error;
    return security_render::render_directory(view);
}

// ── Plugin code-signing settings ────────────────────────────────────────────
//
// Storage model (intentionally minimal — see SKILL.md auth-and-authz §10
// for the full design):
//   * The PEM trust bundle lives at <cert-dir>/plugin-trust-bundle.pem.
//   * Presence of that file = "signing enabled". No separate enabled flag
//     so disk + DB cannot drift out of sync — clearing the file disables
//     signing atomically.
//   * The require flag lives in runtime_config under the
//     plugin_signing::kPluginSigningRequiredKey key.
//   * Bundle metadata (cert count, SHA-256) is recomputed from the file
//     each render rather than denormalised — keeps the source of truth
//     single (the file), at cost of a few-ms re-parse per /settings load.

namespace {

using ::yuzu::server::plugin_signing::trust_bundle_path;
using ::yuzu::server::plugin_signing::TrustBundleStats;
using ::yuzu::server::plugin_signing::validate_trust_bundle_pem;

// Read+validate the on-disk bundle (may be missing). Returns nullopt if the
// file is absent. Returns an error string if present but unreadable / parse
// failure (so the UI can surface "bundle on disk is corrupt" rather than
// silently downgrading to "no bundle").
std::optional<std::expected<TrustBundleStats, std::string>> read_on_disk_bundle() {
    std::error_code ec;
    auto path = trust_bundle_path();
    if (!std::filesystem::exists(path, ec)) {
        return std::nullopt;
    }
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        return std::expected<TrustBundleStats, std::string>(std::unexpect,
                                                            "cannot open " + path.string());
    }
    std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return validate_trust_bundle_pem(content);
}

} // namespace

std::string SettingsRoutes::render_plugin_signing_fragment() {
    // #4028 — shared builder (also feeds the hardened
    // GET /api/v2/agent/plugin-policy, plugin-signing's only REST twin —
    // #4144 moved it from /v1/, now deprecated);
    // this renderer reads the view's fields rather than `bundle`/`required`
    // directly, so both surfaces present the identical underlying data.
    auto bundle = read_on_disk_bundle();

    // #4028 fix-round finding UP-3/CH-2 (governance Gate 4/5, re-derived by
    // sre/compliance-officer/enterprise-readiness): `get_value()` collapses
    // a genuine runtime_config_store read failure to "", identically to a
    // healthy "not required" — and this badge/toggle IS the deliverable an
    // operator reads to know the require-signature state (I3: the caller
    // cannot tell degraded from healthy). This flag is a status RECORD
    // only — no server-side check consumes it today (see the corrected
    // runtime_config_store.hpp file header; an earlier round of this fix
    // wrongly cited ProductPackStore::require_signed_packs_ here, which
    // governs YAML product-pack content, a different artifact from
    // compiled plugin binaries — consistency-auditor's Gate 8 catch).
    // Plugin-binary signature verification, where configured, is local to
    // each agent via its own --plugin-require-signature/--plugin-trust-
    // bundle flags. So this is a display-honesty fix, not an
    // enforcement-bypass fix. `get()` lets a degraded read say so instead
    // of silently reporting "false". The REST handler below applies the
    // identical `get()` switch — keep both in sync (sre finding: a
    // REST/dashboard divergence here would be worse than the original
    // bug).
    bool required = false;
    bool required_status_unknown = false;
    if (runtime_config_store_) {
        auto rc = runtime_config_store_->get(plugin_signing::kPluginSigningRequiredKey);
        if (!rc.has_value()) {
            required_status_unknown = true;
        } else {
            required = rc->has_value() && rc->value().value == "true";
        }
    }
    return render_plugin_signing_panel(bundle, required, required_status_unknown);
}

// Pure renderer: the three inputs are everything the panel depends on, so a unit test can
// drive every state (bundle present or absent, required on or off, 17+ subjects) without
// touching the real certs directory.
std::string render_plugin_signing_panel(
    const std::optional<std::expected<plugin_signing::TrustBundleStats, std::string>>& bundle,
    bool required, bool required_status_unknown) {
    std::string html;
    const auto v = settings_model::build_plugin_signing_settings(required, bundle);
    const bool enabled = v.at("enabled").get<bool>();

    // Status badge
    std::string badge_cls, badge_text;
    if (required_status_unknown) {
        badge_cls = "role-bad"; // red -- distinct from every real state below
        badge_text = "Require-signature status unknown (config store unavailable)";
    } else if (enabled && required) {
        badge_cls = "role-ok"; // green
        badge_text = "Enforced (required)";
    } else if (enabled) {
        badge_cls = "role-warn"; // amber
        badge_text = "Trust bundle loaded (transitional)";
    } else {
        badge_cls = ""; // muted
        badge_text = "Disabled";
    }
    html += "<div style=\"margin-bottom:1rem\">"
            "  <span class=\"role-badge " +
            badge_cls + "\">" + badge_text + "</span></div>";
    if (required_status_unknown) {
        html += "<div class=\"feedback feedback-error\">Runtime config store is unavailable, "
                "so the Require-signature toggle's saved value could not be read. This flag "
                "is a status record only -- no server-side check consumes it today. Plugin "
                "signature verification, where an agent is configured for it, is local to "
                "that agent (its own <code>--plugin-require-signature</code> / "
                "<code>--plugin-trust-bundle</code> flags) and is unaffected by this outage. "
                "It means this page cannot currently show whether Require is on or off. "
                "Retry shortly.</div>";
    }

    // Current state
    if (enabled) {
        html += "<div class=\"form-row\"><label>Trust anchors</label>"
                "<span>" +
                std::to_string(v.at("cert_count").get<int>()) + " certificate(s)</span></div>";
        html += "<div class=\"form-row\"><label>Bundle SHA-256</label>"
                "<code style=\"word-break:break-all\">" +
                v.at("sha256").get<std::string>() + "</code></div>";
        const auto subjects = v.at("subjects").get<std::vector<std::string>>();
        if (!subjects.empty()) {
            // The helper lists at most 16 subjects but counts every certificate: say so
            // rather than let "40 certificate(s)" sit beside 16 names.
            const auto n_certs = static_cast<std::size_t>(v.at("cert_count").get<int>());
            const std::string subjects_label =
                n_certs > subjects.size()
                    ? "Subjects (first " + std::to_string(subjects.size()) + " of " +
                          std::to_string(n_certs) + ")"
                    : std::string("Subjects");
            html += "<div class=\"form-row\" style=\"align-items:flex-start\">"
                    "<label>" +
                    subjects_label + "</label>"
                    "<div style=\"flex:1;min-width:0\">";
            for (const auto& s : subjects) {
                html += "<div class=\"mono\" "
                        "style=\"color:var(--ink2);overflow-wrap:anywhere\">" +
                        html_escape(s) + "</div>";
            }
            html += "</div></div>";
        }
    } else if (v.at("bundle_unreadable").get<bool>()) {
        html += "<div class=\"feedback feedback-error\">Bundle on disk is unreadable: " +
                html_escape(v.at("bundle_error").get<std::string>()) + "</div>";
    } else {
        html += "<p class=\"muted\">"
                "No trust bundle uploaded. Plugin signature verification is off "
                "for every agent connected to this server.</p>";
    }

    // Fleet-suicide warning: Yuzu-shipped plugins are not currently
    // signed. An operator who enables Require=on without first signing
    // the in-tree plugins will reject every Yuzu-shipped plugin
    // fleet-wide on next agent restart. Make the risk explicit before
    // they touch the toggle (governance hardening round 1, ER-1).
    html += "<div class=\"feedback feedback-warning\">"
            "<strong>Heads up.</strong> Yuzu-shipped plugins do not yet "
            "include CMS signatures. Enabling <em>Require signed plugins</em> "
            "will cause agents to reject every Yuzu-bundled plugin at next "
            "scan. Use the transitional mode (bundle uploaded, Require off) "
            "until you have signed every plugin your fleet uses, including "
            "the ones shipped under <code>agents/plugins/</code>."
            "</div>";

    // Upload form (multipart so curl/UI both work)
    html += "<hr style=\"border:none;border-top:1px solid var(--line);"
            "margin:1rem 0\">";
    // Key-changing: uploading replaces the trust anchor every agent verifies against.
    // Name what is being replaced; nothing to confirm on a first upload (no bundle).
    html += "<form hx-post=\"/api/settings/plugin-signing/upload\" "
            "hx-target=\"#plugin-signing-section\" hx-swap=\"innerHTML\" "
            "hx-encoding=\"multipart/form-data\"";
    if (enabled) {
        html += " hx-confirm=\"Replace the trust bundle (" +
                std::to_string(v.at("cert_count").get<int>()) + " certificate(s), SHA-256 " +
                html_escape(v.at("sha256").get<std::string>()) +
                ")? Agents verify against the new bundle on their next start.\"";
    }
    html += ">";
    html += "<div class=\"form-row\" style=\"align-items:center\">"
            "<label>PEM trust bundle</label>"
            "<input type=\"file\" name=\"file\" accept=\".pem,.crt,application/x-pem-file\" "
            "required style=\"flex:1;min-width:0\"></div>";
    html += "<div class=\"form-row\"><label></label>"
            "<button type=\"submit\" class=\"btn btn-primary\">"
            "Upload &amp; verify</button></div>";
    html += "</form>";

    // Toggle: require signature (only meaningful when bundle is loaded).
    // #4028 fix-round finding (consistency-auditor/unhappy-path, Gate 8):
    // also gated on !required_status_unknown -- otherwise this form
    // renders with the checkbox defaulted UNCHECKED (since `required`
    // stays false when its true value could not be read) while the
    // banner above says the value is unknown, and submitting Save writes
    // "false" unconditionally, silently discarding whatever the real
    // prior value was the moment the store recovers. Suppress the whole
    // form (and the Clear button below it) until a real read succeeds --
    // forcing a retry is strictly safer than presenting a write control
    // whose displayed state the page itself just declared untrustworthy.
    if (enabled && !required_status_unknown) {
        // The confirm is a static hx-confirm, attached whenever the stored flag is currently
        // off: the browser cannot tell whether THIS save ticks the box, so the text is
        // conditional ("If Require signed plugins is ticked ...") and carries the same
        // Heads-up as the warning above. With the flag already on, no confirm is attached.
        html += "<form hx-post=\"/api/settings/plugin-signing/require\" "
                "hx-target=\"#plugin-signing-section\" hx-swap=\"innerHTML\" ";
        if (!required) {
            html += "hx-confirm=\"Save this setting? If Require signed plugins is ticked: "
                    "Yuzu-shipped plugins do not yet include CMS signatures, so an agent "
                    "started with --plugin-require-signature will reject every Yuzu-bundled "
                    "plugin at its next scan. This server only records the flag; each agent "
                    "enforces its own flags.\" ";
        }
        html += "style=\"margin-top:0.75rem\">";
        html += "<div class=\"form-row\">"
                "<label>Require signed plugins</label>"
                "<label style=\"display:flex;align-items:center;gap:0.5rem;flex:1\">"
                "<input type=\"checkbox\" name=\"required\" value=\"true\"" +
                std::string(required ? " checked" : "") +
                "><span class=\"hint\">"
                "Recorded here and served with the trust bundle. Each agent enforces its own "
                "<code>--plugin-require-signature</code>.</span>"
                "</label></div>";
        html += "<div class=\"form-row\"><label></label>"
                "<button type=\"submit\" class=\"btn btn-secondary\">Save</button></div>";
        html += "</form>";

        // Clear button — separate form so it can have a confirm.
        // Confirm copy is deliberate about what is and isn't possible
        // today: there is no automatic agent-side bundle refresh, so a
        // running agent that already loaded plugins continues to use
        // its in-process verification state. The bundle on the server
        // is removed; new agent starts (or future auto-refresh) will
        // see no bundle. Operators rotating away from a compromised CA
        // need to also restart agents (governance hardening round 1,
        // UP-5).
        html += "<form hx-post=\"/api/settings/plugin-signing/clear\" "
                "hx-target=\"#plugin-signing-section\" hx-swap=\"innerHTML\" "
                "hx-confirm=\"Remove the plugin trust bundle and reset the require flag? "
                "This stops new agent starts from verifying signatures, but already-running "
                "agents keep their in-process state until they restart. "
                "If you are rotating away from a compromised CA, restart your agents.\" "
                "style=\"margin-top:0.75rem\">";
        html += "<div class=\"form-row\"><label></label>"
                "<button type=\"submit\" class=\"btn btn-danger\">Remove trust bundle</button>"
                "</div></form>";
    }

    // Operator help
    html += "<hr style=\"border:none;border-top:1px solid var(--line);"
            "margin:1rem 0\">";
    html += "<p class=\"section-note\" style=\"margin-top:0\"><strong>Agent distribution.</strong> The bundle "
            "is served at <code>GET /api/v2/agent/plugin-policy</code> "
            "(<em>admin-only</em> — operators distribute to agents via the "
            "standard config-management flow; the deprecated "
            "<code>/v1/</code> shape still works during its announced "
            "removal window). Agents are pointed at a local "
            "file via <code>--plugin-trust-bundle</code>; automatic agent-side "
            "fetch is a forthcoming change, at which point this endpoint will "
            "gain a dedicated agent identity.</p>";
    html += "<p class=\"section-note\">"
            "<strong>Signing recipe:</strong> "
            "<code>openssl cms -sign -binary -nodetach=false -signer signer.pem "
            "-inkey signer.key -in plugin.so -outform pem -out plugin.so.sig</code>. "
            "See <a href=\"/docs#plugin-code-signing\">user manual</a> for the full workflow.</p>";

    return html;
}

bool SettingsRoutes::refuse_engine_session(const httplib::Request& req, httplib::Response& res,
                                           const auth::Session& session, const char* verb,
                                           const char* securable, const std::string& target_id,
                                           bool also_mcp_tier) const {
    const bool engine = session.is_engine();
    if (!engine && !(also_mcp_tier && !session.mcp_tier.empty()))
        return false;
    // As the REST twins' `deny_engine_session`: a dropped denial row is carried by
    // Sec-Audit-Failed, the 403 stands (a denial commits no mutation).
    (void)detail::emit_behavioral_audit(audit_read_fn_, req, res, verb, "denied", securable,
                                        target_id,
                                        engine ? "engine_session_denied" : "mcp_session_denied");
    res.status = 403;
    // As the Access tokens panel's own belt 403 (access_tokens_routes.cpp).
    res.set_header("Cache-Control", "no-store");
    res.set_content(detail::a4_error(res, engine ? "engine principals cannot access this endpoint"
                                                 : "this credential cannot access this endpoint"),
                    "application/json");
    return true;
}

bool SettingsRoutes::refuse_cross_site(const httplib::Request& req, httplib::Response& res,
                                       const auth::Session& session,
                                       const std::string& endpoint) const {
    if (!browser_write_is_cross_site(session.auth_source, req.get_header_value("Host"),
                                     req.get_header_value("Origin"), req.get_header_value("Referer"),
                                     cfg_ ? std::span<const std::string>(cfg_->csrf_trusted_origins)
                                          : std::span<const std::string>{}))
        return false;
    audit_fn_(req, "csrf.denied", "denied", "Endpoint", endpoint,
              "cross-site or header-less browser write refused");
    res.status = 403;
    res.set_content(detail::a4_error(res, "cross-site request refused"), "application/json");
    return true;
}

// ── Route registration ──────────────────────────────────────────────────────

// Production overload — wraps httplib::Server in an HttplibRouteSink and
// delegates to the sink-based implementation below. Tests bypass this and
// call the sink overload directly with their own TestRouteSink (#438).
void SettingsRoutes::register_routes(
    httplib::Server& svr, AuthFn auth_fn, AdminFn admin_fn, PermFn perm_fn, AuditFn audit_fn,
    Config& cfg, auth::AuthManager& auth_mgr, auth::AutoApproveEngine& auto_approve,
    ApiTokenStore* api_token_store, ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
    UpdateRegistry* update_registry, RuntimeConfigStore* runtime_config_store,
    AuditStore* audit_store, bool gateway_enabled, GatewaySessionCountFn gateway_session_count_fn,
    AgentsJsonFn agents_json_fn, std::shared_mutex& oidc_mu,
    std::unique_ptr<oidc::OidcProvider>& oidc_provider, yuzu::MetricsRegistry* metrics_registry,
    StepUpFn step_up_fn, AuditReadFn audit_read_fn) {
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(auth_fn), std::move(admin_fn), std::move(perm_fn),
                    std::move(audit_fn), cfg, auth_mgr, auto_approve, api_token_store,
                    mgmt_group_store, tag_store, update_registry, runtime_config_store, audit_store,
                    gateway_enabled, std::move(gateway_session_count_fn), std::move(agents_json_fn),
                    oidc_mu, oidc_provider, metrics_registry, std::move(step_up_fn),
                    std::move(audit_read_fn));
}

void SettingsRoutes::register_routes(
    HttpRouteSink& sink, AuthFn auth_fn, AdminFn admin_fn, PermFn perm_fn, AuditFn audit_fn,
    Config& cfg, auth::AuthManager& auth_mgr, auth::AutoApproveEngine& auto_approve,
    ApiTokenStore* api_token_store, ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
    UpdateRegistry* update_registry, RuntimeConfigStore* runtime_config_store,
    AuditStore* audit_store, bool gateway_enabled, GatewaySessionCountFn gateway_session_count_fn,
    AgentsJsonFn agents_json_fn, std::shared_mutex& oidc_mu,
    std::unique_ptr<oidc::OidcProvider>& oidc_provider, yuzu::MetricsRegistry* metrics_registry,
    StepUpFn step_up_fn, AuditReadFn audit_read_fn) {
    // Store dependency pointers
    auth_fn_ = std::move(auth_fn);
    admin_fn_ = std::move(admin_fn);
    perm_fn_ = std::move(perm_fn);
    audit_fn_ = std::move(audit_fn);
    audit_read_fn_ = std::move(audit_read_fn);
    cfg_ = &cfg;
    auth_mgr_ = &auth_mgr;
    auto_approve_ = &auto_approve;
    api_token_store_ = api_token_store;
    mgmt_group_store_ = mgmt_group_store;
    tag_store_ = tag_store;
    update_registry_ = update_registry;
    runtime_config_store_ = runtime_config_store;
    audit_store_ = audit_store;
    gateway_enabled_ = gateway_enabled;
    gateway_session_count_fn_ = std::move(gateway_session_count_fn);
    agents_json_fn_ = std::move(agents_json_fn);
    oidc_mu_ = &oidc_mu;
    oidc_provider_ = &oidc_provider;
    metrics_registry_ = metrics_registry;
    step_up_fn_ = std::move(step_up_fn);
    // The closed route set of the factor-changed refusal, pre-seeded so increase() sees the first
    // event of each series (#5177). Registered here because only this file increments it.
    if (metrics_registry_) {
        metrics_registry_->describe(
            "yuzu_auth_mfa_factor_changed_total",
            "Factor-credential requests refused 409 because the account's MFA factor changed "
            "between the step-up gate and the mutation, by route (recovery_codes|disable)",
            "counter");
        for (const char* route : {"recovery_codes", "disable"})
            metrics_registry_->counter("yuzu_auth_mfa_factor_changed_total", {{"route", route}});
    }

    // -- Settings page (admin only) -------------------------------------------
    sink.Get("/settings", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res)) {
            res.set_redirect("/");
            return;
        }
        res.set_content(kSettingsHtml, "text/html; charset=utf-8");
    });

    // Security and sign-in (System page): SSO, two-factor, dashboard HTTPS, agent mTLS. Hosts
    // the same four fragments /settings loads; no new fragment or REST route.
    sink.Get("/settings/security", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res)) {
            res.set_redirect("/");
            return;
        }
        res.set_content(kSettingsSecurityHtml, "text/html; charset=utf-8");
    });

    // -- Settings HTMX fragment endpoints -------------------------------------
    //
    // NOTE: the Settings → Internal CA panel — `GET /fragments/settings/ca` and
    // `POST /api/settings/ca/revoke` — is NOT here; it lives in `ca_routes.cpp`
    // (PKI PR4b), which already owns the CaStore + CRL-publish callback. Look
    // there for those two `/...settings/ca...` handlers.

    sink.Get("/fragments/settings/tls",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_tls_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. TlsConfig:Read (Administrator-only via the
    // rbac_store.cpp seed, floored in authz_topology_floor.hpp so an
    // RBAC-off deployment stays admin-gated). Audited fail-closed (§4):
    // TLS/mTLS posture + cert paths are named recon value in #4028's
    // Evidence section (same reasoning the plugin-signing route below
    // already carries in its own comment).
    sink.Get("/api/v1/settings/tls", [this](const httplib::Request& req, httplib::Response& res) {
        if (!perm_fn_(req, res, "TlsConfig", "Read"))
            return;
        if (!detail::emit_behavioral_audit(audit_read_fn_, req, res, "settings.tls.read",
                                           "success", "TlsConfig", "tls", "REST settings read")) {
            res.status = 503;
            res.set_content(detail::a4_error(res,
                                             "audit subsystem unavailable; refusing to "
                                             "serve settings data without durable evidence",
                                             detail::A4ErrorOpts{
                                                 .retry_after_ms = 5000,
                                                 .remediation = "retry after the audit subsystem "
                                                                "recovers"}),
                            "application/json");
            return;
        }
        res.set_content(settings_ok_envelope(settings_model::build_tls_settings(*cfg_)).dump(),
                        "application/json");
    });

    sink.Get(
        "/fragments/settings/users", [this](const httplib::Request& req, httplib::Response& res) {
            if (!admin_fn_(req, res))
                return;
            auto session = auth_fn_(req, res);
            if (!session) {
                // Match the DELETE handler's defensive branch: if
                // admin_fn_ passes but auth_fn_ returns nullopt the
                // two callbacks have disagreed (concurrent logout,
                // stale cookie, OIDC session expiry between calls).
                // Refuse to render with empty self_name — that path
                // would emit Remove buttons on every row including
                // the operator's own, resurrecting #403 inside the
                // dashboard fragment.
                res.status = 401;
                return;
            }
            if (session->username.empty()) {
                // Defense-in-depth against an upstream auth bug
                // (e.g. OIDC mis-config returning empty
                // preferred_username). Empty session->username would
                // make the is_self comparison in render_users_fragment
                // never match any row, and would also let a hand-
                // crafted DELETE against an empty-username row
                // succeed via "" == "" — see governance Gate 4 UP-1.
                spdlog::error("/fragments/settings/users: session has empty username; "
                              "refusing to render (likely upstream auth misconfiguration)");
                res.status = 500;
                return;
            }
            no_store_private(res);
            res.set_content(render_users_fragment(session->username), "text/html; charset=utf-8");
        });

    sink.Get("/fragments/settings/tokens",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!read_admin(req, res))
                     return;
                 no_store_private(res);
                 res.set_content(render_tokens_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/pending",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!read_admin(req, res))
                     return;
                 no_store_private(res);
                 res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/auto-approve",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!read_admin(req, res))
                     return;
                 res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/api-tokens", [this](const httplib::Request& req,
                                                      httplib::Response& res) {
        if (!perm_fn_(req, res, "ApiToken", "Read"))
            return;
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        // Non-admins see only their own tokens (Gate 4 finding C1).
        std::string filter = auth::effective_role(*session) == auth::Role::admin
                                 ? std::string{}
                                 : session->username; // JIT elevation → admin view
        no_store_private(res);
        res.set_content(render_api_tokens_fragment({}, filter), "text/html; charset=utf-8");
    });

    // Engine Principals admin console (design doc §3.1, plan PR 4.3). Read-
    // only render — every mutation (create/rotate/revoke/transfer-owner)
    // posts directly to the REST surface at /api/v1/engine-principals/...
    // (built alongside this task); this fragment refreshes on the
    // `refreshEnginePrincipals` body event that REST mutation's `HX-Trigger`
    // response header fires, mirroring the API-tokens block's refresh
    // pattern.
    //
    // Gated as its REST twin GET /api/v1/engine-principals (#5882): EnginePrincipal:Read,
    // then the session, then the engine-session belt. The panel applies the same permission
    // test as the route. Each difference is stricter, a different refusal, a different
    // rendering of a store failure, or a different audit record; none admits a caller the
    // route refuses. There are SEVEN, listed once with their rationale in
    // docs/user-manual/upgrading.md (the count is pinned lexically by DifferenceListCount in
    // tests/test_access_wiring_lexical.py; the render cases of 4 and 5 are in
    // test_engine_principal_lifecycle.cpp, their audit halves in
    // test_settings_engine_panel_authz.cpp):
    //  1. an absent engine-principal store is an in-page note on a 200 (the route answers
    //     503), because htmx would not swap the note otherwise;
    //  2. an engine session with the store absent gets the belt's 403 where the route
    //     answers 503;
    //  3. an MCP-tier token is REFUSED (403, audited `mcp_session_denied`), as the Access
    //     tokens panel and the pre-#5882 administrator gate did (#520): a cookie-session
    //     dashboard panel is not an MCP surface. The route admits an administrator's MCP
    //     token on its creator's authority;
    //  4. credential counts, in two cases: (a) a count that cannot be read renders
    //     "unavailable" on a 200 (no Mint or Rotate) and still writes the success row, where
    //     the route answers 503 with a failure row; (b) with no token store wired (not a
    //     production configuration) the panel renders as in (a), with a Retry (drawn when the
    //     roster has rows) that cannot help, while the route answers 200 with every count 0
    //     and its success row;
    //  5. an unreadable roster renders a note with Retry on a 200 and writes no row; the
    //     route answers 503 with a failure row;
    //  6. the revoke Detail cell shows the audit trail's text, so it needs AuditLog:Read
    //     as well (the route returns no audit text at all); a revoked row also shows
    //     revoked_at and superseded_by, which the list route omits (GET /{id} returns both
    //     under the same permission);
    //  7. audit rows: the panel auto-loads, so a refused interactive cookie session writes no
    //     auth.permission_required row (the route writes one), and an API token that lacks
    //     AuditLog:Read writes one extra denied row on a view that lists a revoked principal
    //     (the Detail check), although the view is served.
    // The /settings page itself stays administrator-only, so with RBAC on this panel admits
    // a non-administrator holding the grant (a Viewer) and refuses an account administrator
    // without it; the page script says so rather than leave the panel on "Loading..."
    // (htmx does not swap a 4xx body). Both gates are the quiet probe (difference 7); a
    // token or engine caller keeps its denial row. A successful roster read writes one
    // `engine_principal.list` success row (set-and-proceed, as the route and the Access
    // tokens panel); an absent store or an unreadable roster writes none.
    sink.Get("/fragments/settings/engine-principals",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!read_perm(req, res, "EnginePrincipal", "Read"))
                     return;
                 auto session = auth_fn_(req, res);
                 if (!session)
                     return;
                 // G1 (§9 deny belt), as the twin: an engine-classed session must not
                 // enumerate the engine principals. Plus the MCP-tier refusal above.
                 if (refuse_engine_session(req, res, *session, "engine_principal.list",
                                           "EnginePrincipal", "", /*also_mcp_tier=*/true))
                     return;
                 // The revoke Detail is the audit trail's text: the quiet AuditLog:Read probe
                 // against a scratch response, so a refusal is not an error and writes nothing
                 // for a cookie session. A degraded RBAC read answers "no", never "yes". It is
                 // asked LAZILY, by the renderer and only when a revoked row exists: a token
                 // that lacks the grant keeps the probe's denial row (the quiet treatment is for
                 // interactive cookie sessions only), and a roster with nothing to withhold
                 // must not write one.
                 httplib::Response audit_probe;
                 const auto may_read_audit = [this, &req, &audit_probe]() {
                     return read_perm(req, audit_probe, "AuditLog", "Read");
                 };
                 std::optional<std::size_t> roster_count;
                 // Principal and credential metadata: never cached, never shared, and a cache that
                 // ignores `no-store` still keys on the cookie. As the Access tokens panel's 200
                 // (access_tokens_routes.cpp respond_fragment).
                 no_store_private(res);
                 res.set_content(render_engine_principals_fragment(may_read_audit, &roster_count),
                                 "text/html; charset=utf-8");
                 if (roster_count)
                     (void)detail::emit_behavioral_audit(
                         audit_read_fn_, req, res, "engine_principal.list", "success",
                         "EnginePrincipal", "", "count=" + std::to_string(*roster_count));
             });

    // Periodic Access Reviews (SOC 2 CC6.2) — Settings convenience surface.
    // Gated on AccessReview:Read (matches the REST export/get routes); the
    // fragment renderer itself probes AccessReview:Attest to decide whether
    // to show the write controls (open/attest/flag/close) — see
    // render_access_review_fragment()'s doc comment. The REST endpoints
    // under /api/v1/access-reviews* (rest_api_v1.cpp) and their MCP twins
    // are the ADR-1005 API-parity surface this fragment is a convenience
    // layer over, not a replacement for. Like every one of those routes, both
    // fragments refuse an engine-class session (#6744, `refuse_engine_session`):
    // only a human reads this evidence, whatever custom role the engine holds.
    sink.Get("/fragments/settings/access-reviews",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "AccessReview", "Read"))
                     return;
                 auto session = auth_fn_(req, res);
                 if (!session)
                     return;
                 // #6744: as every /api/v1/access-reviews twin (`deny_engine_session`), only a
                 // human reads this evidence. After the permission gate and the session check,
                 // before any store read.
                 if (refuse_engine_session(req, res, *session, "access_review.list",
                                           "AccessReview"))
                     return;
                 no_store_private(res);
                 AccessReviewReadAudit owed;
                 res.set_content(render_access_review_fragment(req, &owed),
                                 "text/html; charset=utf-8");
                 // Set-and-proceed, as the Access page: a refused or failed read leaves each
                 // owed field empty and writes no row.
                 if (!owed.exported_detail.empty())
                     (void)detail::emit_behavioral_audit(audit_read_fn_, req, res,
                                                         "access_review.exported", "success",
                                                         "AccessReview", "", owed.exported_detail);
                 // The `?campaign_id=` deep link serves a campaign too.
                 if (!owed.served_campaign_id.empty())
                     (void)detail::emit_behavioral_audit(audit_read_fn_, req, res,
                                                         "access_review.get", "success",
                                                         "AccessReview", owed.served_campaign_id, "");
             });

    // Campaign-view sub-fragment — used both for the `?campaign_id=` deep
    // link (e.g. an auditor following an access_review.campaign_opened
    // audit-log row to its target_id) and for the JS-driven refresh after
    // an attest/flag/close action (arLoadCampaign in kAccessReviewScript).
    sink.Get("/fragments/settings/access-reviews/campaign",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "AccessReview", "Read"))
                     return;
                 auto session = auth_fn_(req, res);
                 if (!session)
                     return;
                 std::string id = req.has_param("id") ? req.get_param_value("id") : "";
                 // #6744: the same belt as the main fragment, under the twin's `get` verb. The
                 // denial row carries NO target, as the REST twin's and the Access page's do: `id`
                 // is raw caller input and is never echoed into an audit column.
                 if (refuse_engine_session(req, res, *session, "access_review.get",
                                           "AccessReview"))
                     return;
                 no_store_private(res);
                 AccessReviewReadAudit owed;
                 res.set_content(render_access_review_campaign_fragment(req, id, &owed),
                                 "text/html; charset=utf-8");
                 // As the Access page and the REST twin: one `access_review.get` row, target the
                 // campaign, for a campaign that was read; none for an unknown or malformed id.
                 if (!owed.served_campaign_id.empty())
                     (void)detail::emit_behavioral_audit(audit_read_fn_, req, res,
                                                         "access_review.get", "success",
                                                         "AccessReview", owed.served_campaign_id, "");
             });

    sink.Get("/fragments/settings/management-groups",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "ManagementGroup", "Read"))
                     return;
                 res.set_content(render_management_groups_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/tag-compliance",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "Tag", "Read"))
                     return;
                 res.set_content(render_tag_compliance_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/updates",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_updates_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/gateway",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_gateway_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. ServerConfig:Read (Administrator-only,
    // floored in authz_topology_floor.hpp). NOT audited — "nothing secret"
    // per #4028's Evidence section (operational/infra config), matching this
    // fragment's own unaudited posture today.
    sink.Get("/api/v1/settings/gateway",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "ServerConfig", "Read"))
                     return;
                 auto count = gateway_session_count_fn_ ? gateway_session_count_fn_() : 0;
                 res.set_content(settings_ok_envelope(settings_model::build_gateway_settings(
                                                          *cfg_, gateway_enabled_, count))
                                     .dump(),
                                 "application/json");
             });

    sink.Get("/fragments/settings/server-config",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_server_config_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. ServerConfig:Read. NOT audited — "nothing
    // secret" per #4028's Evidence section.
    sink.Get("/api/v1/settings/server-config",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "ServerConfig", "Read"))
                     return;
                 res.set_content(settings_ok_envelope(server_config_view(*cfg_)).dump(),
                                 "application/json");
             });

    sink.Get("/fragments/settings/https",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_https_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. TlsConfig:Read (grouped with tls — same
    // sub-area, #4028 acceptance criteria). Audited fail-closed (§4) — same
    // recon-value reasoning as GET /api/v1/settings/tls.
    sink.Get("/api/v1/settings/https", [this](const httplib::Request& req, httplib::Response& res) {
        if (!perm_fn_(req, res, "TlsConfig", "Read"))
            return;
        if (!detail::emit_behavioral_audit(audit_read_fn_, req, res, "settings.https.read",
                                           "success", "TlsConfig", "https", "REST settings read")) {
            res.status = 503;
            res.set_content(detail::a4_error(res,
                                             "audit subsystem unavailable; refusing to "
                                             "serve settings data without durable evidence",
                                             detail::A4ErrorOpts{
                                                 .retry_after_ms = 5000,
                                                 .remediation = "retry after the audit subsystem "
                                                                "recovers"}),
                            "application/json");
            return;
        }
        res.set_content(settings_ok_envelope(settings_model::build_https_settings(*cfg_)).dump(),
                        "application/json");
    });

    sink.Get("/fragments/settings/analytics",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 no_store_private(res);
                 res.set_content(render_analytics_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. AnalyticsConfig:Read. Audited fail-closed
    // (§4) — "mixed, leans high (embedded credential risk)" per #4028's
    // Evidence section. The ClickHouse URL is sanitized of userinfo by the
    // shared builder before it reaches this response (see
    // settings_model::sanitize_url_userinfo); the raw password is never
    // read into the payload at all.
    sink.Get("/api/v1/settings/analytics",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "AnalyticsConfig", "Read"))
                     return;
                 if (!detail::emit_behavioral_audit(audit_read_fn_, req, res,
                                                    "settings.analytics.read", "success",
                                                    "AnalyticsConfig", "analytics",
                                                    "REST settings read")) {
                     res.status = 503;
                     res.set_content(
                         detail::a4_error(res,
                                          "audit subsystem unavailable; refusing to serve "
                                          "settings data without durable evidence",
                                          detail::A4ErrorOpts{
                                              .retry_after_ms = 5000,
                                              .remediation = "retry after the audit subsystem "
                                                             "recovers"}),
                         "application/json");
                     return;
                 }
                 res.set_content(
                     settings_ok_envelope(settings_model::build_analytics_settings(*cfg_)).dump(),
                     "application/json");
             });

    sink.Get("/fragments/settings/data-retention",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_data_retention_fragment(), "text/html; charset=utf-8");
             });

    // System > Data and retention page (SYS-4): same admin gate and redirect as
    // GET /settings. A page route, not ledgered (the parity check covers only
    // /fragments/* and /api/*).
    sink.Get("/settings/data", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res)) {
            res.set_redirect("/");
            return;
        }
        res.set_content(kSettingsDataHtml, "text/html; charset=utf-8");
    });

    // #4028 — REST v1 read-twin. ServerConfig:Read. NOT audited — "lowest
    // sensitivity of the eight" per #4028's Evidence section.
    sink.Get("/api/v1/settings/data-retention",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!perm_fn_(req, res, "ServerConfig", "Read"))
                     return;
                 res.set_content(settings_ok_envelope(retention_view()).dump(),
                                 "application/json");
             });

    sink.Get("/fragments/settings/mcp",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_mcp_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — REST v1 read-twin. ServerConfig:Read. NOT audited — "low
    // sensitivity... an MCP client with a valid token already knows this
    // endpoint exists" per #4028's Evidence section. #520 (see this PR's
    // commit message / docs/mcp-server.md): this route stays REST-only —
    // NOT itself a candidate MCP tool, since #520 explicitly bars MCP
    // tokens from server administration surfaces including "settings".
    sink.Get("/api/v1/settings/mcp", [this](const httplib::Request& req, httplib::Response& res) {
        if (!perm_fn_(req, res, "ServerConfig", "Read"))
            return;
        res.set_content(settings_ok_envelope(settings_model::build_mcp_settings(*cfg_)).dump(),
                        "application/json");
    });

    // -- F1: DEX alerting (per-signal routing + blast-radius thresholds) ------
    sink.Get("/fragments/settings/dex-alerts",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_dex_alerts_fragment(), "text/html; charset=utf-8");
             });

    // -- N2: the DEX page's Alerts tab ------------------------------------------
    // Sub-nav + role note + the same form body, in one fragment so the tab shows
    // the DEX chrome around it. The admin test reads the already-resolved
    // session's effective role and writes NO audit row: the sub-nav links here
    // for every viewer, so a require_admin() probe would log one denied row per
    // non-admin click (REVIEW S1). The three POSTs below keep admin_fn_, which is
    // the real enforcement.
    sink.Get("/fragments/dex/alerts",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const auto session = auth_fn_(req, res);
                 if (!session)
                     return;
                 // Same definition require_admin applies: an active JIT elevation
                 // counts; service-scoped and MCP tokens never do.
                 const bool admin = session->token_scope_service.empty() &&
                                    session->mcp_tier.empty() &&
                                    auth::effective_role(*session) == auth::Role::admin;
                 // The sub-navigation carries the chosen window on, like the other DEX tabs; the
                 // canonical resolver maps a missing or unknown value to 7 days.
                 const int window_days = dex_window_to_days(
                     req.has_param("window") ? req.get_param_value("window") : "7d");
                 std::string html = dex_subnav("alerts", window_days) + dex_alerts_style();
                 if (!admin) {
                     html += "<div class=\"note\" data-denied=\"admin\"><b>Alert settings need the "
                             "Administrator role.</b> Ask an administrator to change DEX alert "
                             "routing, blast-radius thresholds or the cohort export key.</div>";
                 } else {
                     // #dex-alerts-section is the inner swap target of every form
                     // and POST response; the sub-nav above it is never re-rendered.
                     html += "<div id=\"dex-alerts-section\">" + render_dex_alerts_fragment() +
                             "</div>";
                 }
                 res.set_content(html, "text/html; charset=utf-8");
             });

    sink.Post("/api/settings/dex-alerts/routing", [this](const httplib::Request& req,
                                                         httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        if (!runtime_config_store_ || !runtime_config_store_->is_open()) {
            res.status = 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Config store unavailable","level":"error"}})");
            // A4 body alongside the dashboard's own HX-Trigger toast (NOT
            // redundant/dead — do not strip): the dashboard's global htmx
            // config sets responseHandling swap:false for every 4xx/5xx
            // response (see dex_routes.cpp/guardian_routes.cpp), so htmx
            // never renders this body — but a non-htmx caller (REST client,
            // agentic worker) hitting this same /api/settings/* endpoint
            // gets a real A4 envelope instead of an empty body.
            res.set_content(detail::a4_error(res, "Config store unavailable"),
                            "application/json");
            return;
        }
        // Collect every checked "types" value from the urlencoded body and
        // allowlist it against the catalogue — a hand-crafted POST cannot
        // inject arbitrary strings into the stored routing set. (Types absent
        // from the catalogue but ALREADY routed stay re-saveable so the
        // "Other routed types" rows remain clearable; brand-new unknown
        // strings are dropped.)
        std::unordered_set<std::string> catalogue;
        for (const auto& g : dex_signal_groups())
            for (const char* t : g.types)
                catalogue.insert(t);
        const auto previously =
            parse_routed_types(runtime_config_store_->get_value("dex_alert_routing"));
        std::unordered_set<std::string> selected;
        std::size_t pos = 0;
        while (pos < req.body.size() && selected.size() < 512) {
            const auto amp = req.body.find('&', pos);
            const auto pair = req.body.substr(
                pos, (amp == std::string::npos ? req.body.size() : amp) - pos);
            pos = (amp == std::string::npos) ? req.body.size() : amp + 1;
            if (!pair.starts_with("types="))
                continue;
            std::string v = pair.substr(6);
            // obs_types are [a-z_.] — percent-decode just %2E defensively and
            // reject anything else encoded (no legitimate type needs it).
            std::string decoded;
            decoded.reserve(v.size());
            bool bad = false;
            for (std::size_t i = 0; i < v.size(); ++i) {
                const char c = v[i];
                if (c == '%') {
                    if (v.compare(i, 3, "%2E") == 0 || v.compare(i, 3, "%2e") == 0) {
                        decoded += '.';
                        i += 2;
                    } else {
                        bad = true;
                        break;
                    }
                } else if (c == '+') {
                    bad = true; // no spaces in obs_types
                    break;
                } else {
                    decoded += c;
                }
            }
            if (bad || decoded.empty() || decoded.size() > 128)
                continue;
            if (catalogue.count(decoded) || previously.count(decoded))
                selected.insert(std::move(decoded));
        }
        auto session = auth_fn_(req, res);
        if (!session)
            return; // 401 written: the gate's credential is gone, so nothing is saved
        const auto json = routed_types_to_json(selected);
        auto rc = runtime_config_store_->set("dex_alert_routing", json, session->username);
        if (!rc) {
            res.status = 500;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Failed to save routing","level":"error"}})");
            // A4 body alongside the toast (swap:false discards it on the
            // dashboard, but a non-htmx caller now gets a real envelope).
            res.set_content(detail::a4_error(res, rc.error()), "application/json");
            return;
        }
        if (dex_alert_apply_fn_)
            dex_alert_apply_fn_(); // live — no restart
        // Record the FULL routed set, not just a count: runtime_config is a
        // key→value store with no history, so this audit row is the sole
        // change-management evidence of WHICH types were routed (gov compliance).
        audit_fn_(req, "settings.dex_alerts.routing", "success", "RuntimeConfig",
                  "dex_alert_routing", "routed=" + json);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"DEX alert routing saved","level":"success"}})");
        res.set_content(render_dex_alerts_fragment(), "text/html; charset=utf-8");
    });

    sink.Post("/api/settings/dex-alerts/blast", [this](const httplib::Request& req,
                                                       httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        if (!runtime_config_store_ || !runtime_config_store_->is_open()) {
            res.status = 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Config store unavailable","level":"error"}})");
            res.set_content(detail::a4_error(res, "Config store unavailable"),
                            "application/json");
            return;
        }
        // Clamp server-side to the same ranges update_alert_shape enforces, so
        // the STORED values always match the LIVE values (no silent divergence
        // between what the UI shows and what the detector runs).
        // A present-but-malformed field is a 400 with NOTHING saved: `stoi("0x10")` is 0 and
        // `stoi("5abc")` is 5, so a typo used to persist a different (clamped) threshold
        // than the one the operator typed (#4644). Empty/absent keeps the default.
        bool malformed = false;
        auto clamp_int = [&](const char* field, int lo, int hi, int fallback) {
            const auto v = extract_form_value(req.body, field);
            if (v.empty())
                return fallback;
            const auto parsed = yuzu::server::parse_query_int<int>(v);
            if (!parsed) {
                malformed = true;
                return fallback;
            }
            return std::clamp(*parsed, lo, hi);
        };
        const BlastRadiusConfig d{};
        const int min_dev = clamp_int("min_devices", 2, 100000, d.min_devices);
        const int win_s = clamp_int("window_seconds", 60, 86400, d.window_seconds);
        const int cool_s = clamp_int("cooldown_seconds", 0, 7 * 86400, d.cooldown_seconds);
        if (malformed) {
            res.status = 400;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Thresholds must be whole numbers","level":"error"}})");
            res.set_content(detail::a4_error(res, "invalid numeric parameter"),
                            "application/json");
            return;
        }
        auto session = auth_fn_(req, res);
        if (!session)
            return; // as above: nothing is saved
        const std::string by = session->username;
        bool ok = true;
        ok &= runtime_config_store_->set("dex_blast_min_devices", std::to_string(min_dev), by)
                  .has_value();
        ok &= runtime_config_store_->set("dex_blast_window_seconds", std::to_string(win_s), by)
                  .has_value();
        ok &= runtime_config_store_->set("dex_blast_cooldown_seconds", std::to_string(cool_s), by)
                  .has_value();
        if (!ok) {
            res.status = 500;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Failed to save thresholds","level":"error"}})");
            res.set_content(detail::a4_error(res, "Failed to save thresholds"),
                            "application/json");
            return;
        }
        if (dex_alert_apply_fn_)
            dex_alert_apply_fn_(); // live — no restart
        audit_fn_(req, "settings.dex_alerts.blast", "success", "RuntimeConfig",
                  "dex_blast_thresholds",
                  "min_devices=" + std::to_string(min_dev) + ", window=" + std::to_string(win_s) +
                      "s, cooldown=" + std::to_string(cool_s) + "s");
        res.set_header(
            "HX-Trigger",
            R"({"showToast":{"message":"Blast-radius thresholds saved","level":"success"}})");
        res.set_content(render_dex_alerts_fragment(), "text/html; charset=utf-8");
    });

    // -- F2a PR3: cohort metrics export key (Grafana) --------------------------
    sink.Post("/api/settings/dex-alerts/cohort-export", [this](const httplib::Request& req,
                                                               httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        if (!runtime_config_store_ || !runtime_config_store_->is_open()) {
            res.status = 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Config store unavailable","level":"error"}})");
            res.set_content(detail::a4_error(res, "Config store unavailable"),
                            "application/json");
            return;
        }
        // extract_form_value already percent-decodes (':' → %3A is in the
        // tag-key alphabet) — do NOT decode twice (G2 sec-L1: a double decode
        // diverges from the sibling POSTs; validate_key runs after and fails
        // closed either way). Empty disables the export — a valid, auditable
        // choice.
        const std::string key = extract_form_value(req.body, "export_key");
        if (!key.empty() && !TagStore::validate_key(key)) {
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"j({"showToast":{"message":"Invalid tag key ([A-Za-z0-9_.:-], max 64)","level":"error"}})j");
            res.set_content(
                detail::a4_error(res, "Invalid tag key ([A-Za-z0-9_.:-], max 64)"),
                "application/json");
            return;
        }
        auto session = auth_fn_(req, res);
        if (!session)
            return; // as above: nothing is saved
        auto rc = runtime_config_store_->set("dex_cohort_export_key", key, session->username);
        if (!rc) {
            res.status = 500;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Failed to save export key","level":"error"}})");
            res.set_content(detail::a4_error(res, rc.error()), "application/json");
            return;
        }
        if (dex_alert_apply_fn_)
            dex_alert_apply_fn_(); // live — next gauge sweep uses the new key
        audit_fn_(req, "settings.dex_alerts.cohort_export", "success", "RuntimeConfig",
                  "dex_cohort_export_key",
                  key.empty() ? "export disabled" : "export_key=" + key);
        res.set_header(
            "HX-Trigger",
            R"({"showToast":{"message":"Cohort export key saved","level":"success"}})");
        res.set_content(render_dex_alerts_fragment(), "text/html; charset=utf-8");
    });

    // -- AP-3.12: the DEX page's Scoring tab -----------------------------------------
    // Reads gate on GuaranteedState:Read (the quiet probe server.cpp binds, else perm_fn_)
    // BEFORE either the policy or the application names are read, exactly as GET
    // /api/v1/dex/score-policy and /fragments/dex/apps gate. Whether the page is editable is the
    // REST write gate (Infrastructure:Write), asked through the same quiet probe into a scratch
    // response, so a reader without it gets the page with every control disabled and no denied
    // row for a page view. The three POSTs gate on the loud perm_fn_ for both pairs, the write
    // first (dex_scoring_post).
    sink.Get("/fragments/dex/scoring", [this](const httplib::Request& req,
                                              httplib::Response& res) {
        if (!read_perm(req, res, "GuaranteedState", "Read"))
            return;
        if (!auth_fn_(req, res))
            return;
        httplib::Response scratch; // the probe's refusal lands here, never on the page
        const bool editable = read_perm(req, scratch, "Infrastructure", "Write");
        // The sub-navigation carries the chosen window on, like the other DEX tabs; the canonical
        // resolver maps a missing or unknown value to 7 days.
        const int window_days =
            dex_window_to_days(req.has_param("window") ? req.get_param_value("window") : "7d");
        std::string html = dex_subnav("scoring", window_days) + dex_alerts_style();
        // #dex-scoring-section is the inner swap target of every POST; the sub-nav above it is
        // never re-rendered.
        html += "<div id=\"dex-scoring-section\">";
        if (!dex_score_policy_writer_ || !dex_score_policy_writer_->read_stored) {
            html += kDexScoringUnavailable;
        } else if (const auto in_force = dex_scoring_in_force(*dex_score_policy_writer_);
                   !in_force) {
            spdlog::warn("GET /fragments/dex/scoring: store read failed: {}",
                         ::yuzu::log_key_token(in_force.error()));
            html += kDexScoringUnavailable;
        } else {
            html += render_dex_scoring_section(*in_force, editable, in_force->revision, nullptr,
                                               std::nullopt, std::nullopt, "");
        }
        html += "</div>";
        res.set_content(html, "text/html; charset=utf-8");
    });
    sink.Post("/api/settings/dex-scoring/save",
              [this](const httplib::Request& req, httplib::Response& res) {
                  dex_scoring_post(req, res, DexScorePolicyWriteRequest::Op::Put, false);
              });
    sink.Post("/api/settings/dex-scoring/preview",
              [this](const httplib::Request& req, httplib::Response& res) {
                  dex_scoring_post(req, res, DexScorePolicyWriteRequest::Op::Put, true);
              });
    sink.Post("/api/settings/dex-scoring/reset",
              [this](const httplib::Request& req, httplib::Response& res) {
                  dex_scoring_post(req, res, DexScorePolicyWriteRequest::Op::Reset, false);
              });

    sink.Get("/fragments/settings/plugin-signing",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_plugin_signing_fragment(), "text/html; charset=utf-8");
             });

    // #4028 — no parallel `/api/v1/settings/plugin-signing` route: the
    // acceptance criteria is explicit that plugin-signing's REST twin is the
    // hardened `GET /api/v2/agent/plugin-policy` below (already existed
    // off-ledger at /v1/; #4144 moved the hardening there — see that
    // handler's own comment), not a second route duplicating its data.

    // -- Plugin Code Signing: upload PEM trust bundle (admin) -----------------
    sink.Post("/api/settings/plugin-signing/upload", [this](const httplib::Request& req,
                                                            httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        std::string content;
        if (SETTINGS_REQ_HAS_FILE(req, "file")) {
            content = SETTINGS_REQ_GET_FILE(req, "file").content;
        }
        if (content.empty()) {
            res.status = 400;
            res.set_header("HX-Retarget", "#plugin-signing-section");
            res.set_content("<span class=\"feedback-error\">Upload a PEM file.</span>",
                            "text/html; charset=utf-8");
            return;
        }
        if (content.size() > 256 * 1024) {
            res.status = 400;
            res.set_header("HX-Retarget", "#plugin-signing-section");
            res.set_content(
                "<span class=\"feedback-error\">PEM bundle too large (max 256 KB).</span>",
                "text/html; charset=utf-8");
            return;
        }

        auto stats = validate_trust_bundle_pem(content);
        if (!stats) {
            res.status = 400;
            res.set_header("HX-Retarget", "#plugin-signing-section");
            res.set_content("<span class=\"feedback-error\">Rejected: " +
                                html_escape(stats.error()) + "</span>",
                            "text/html; charset=utf-8");
            // result="failure" — PEM validation rejected the operator's input.
            // Vocabulary: success/failure/denied per audit_store.hpp:28.
            // ("rejected" was a novel token that silently undercounts
            // the Prometheus events_other_ bucket — fixed in
            // governance hardening round 1, arch-B1 / CONS-B2 / CC7.2.)
            audit_fn_(req, "plugin_signing.bundle.uploaded", "failure", "PluginTrustBundle",
                      "trust-bundle", stats.error());
            return;
        }

        auto cert_dir = auth::default_cert_dir();
        std::error_code ec;
        std::filesystem::create_directories(cert_dir, ec);
        if (ec) {
            res.status = 500;
            res.set_header("HX-Retarget", "#plugin-signing-section");
            res.set_content("<span class=\"feedback-error\">Cannot create cert directory.</span>",
                            "text/html; charset=utf-8");
            return;
        }
        // Atomic write: stage in a sibling temp file, then rename
        // over the destination. Same-directory rename is
        // POSIX-atomic and Windows-replace-atomic via MoveFileExW.
        // Prevents the torn-read window where a concurrent
        // /api/v1/agent/plugin-policy fetch reads a 0-byte or
        // partial PEM mid-write (sec-MED-1 / UP-1 / UP-2 / UP-16
        // / hp-S1).
        auto out_path = trust_bundle_path();
        auto tmp_path = out_path;
        tmp_path += ".tmp";
        {
            std::ofstream f(tmp_path, std::ios::binary | std::ios::trunc);
            if (!f.is_open()) {
                res.status = 500;
                res.set_header("HX-Retarget", "#plugin-signing-section");
                res.set_content(
                    "<span class=\"feedback-error\">Cannot write trust bundle file.</span>",
                    "text/html; charset=utf-8");
                return;
            }
            f.write(content.data(), static_cast<std::streamsize>(content.size()));
            f.flush();
            // Surface short-write / disk-full / EIO before we
            // attempt the atomic rename. Without this, a partial
            // tmp file would be renamed into place and the
            // operator would see "uploaded" while agents see
            // a corrupt bundle (hp-S1 / UP-16).
            if (!f.good()) {
                std::error_code rmec;
                std::filesystem::remove(tmp_path, rmec);
                res.status = 500;
                res.set_header("HX-Retarget", "#plugin-signing-section");
                res.set_content(
                    "<span class=\"feedback-error\">Trust bundle write failed (disk full?).</span>",
                    "text/html; charset=utf-8");
                return;
            }
        }
        std::error_code rnec;
        std::filesystem::rename(tmp_path, out_path, rnec);
        if (rnec) {
            std::error_code rmec;
            std::filesystem::remove(tmp_path, rmec);
            res.status = 500;
            res.set_header("HX-Retarget", "#plugin-signing-section");
            res.set_content(
                "<span class=\"feedback-error\">Atomic rename of trust bundle failed: " +
                    html_escape(rnec.message()) + "</span>",
                "text/html; charset=utf-8");
            return;
        }
        // Trust bundles are public-readable (only contains
        // X.509 certs, no private keys).

        spdlog::info("Plugin trust bundle uploaded: {} ({} certs, sha256 {})", out_path.string(),
                     stats->cert_count, stats->sha256_hex);
        audit_fn_(req, "plugin_signing.bundle.uploaded", "success", "PluginTrustBundle",
                  "trust-bundle",
                  std::to_string(stats->cert_count) + " cert(s), sha256=" + stats->sha256_hex);

        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Trust bundle uploaded","level":"success"}})");
        res.set_content(render_plugin_signing_fragment(), "text/html; charset=utf-8");
    });

    // -- Plugin Code Signing: clear trust bundle (admin) ----------------------
    sink.Post("/api/settings/plugin-signing/clear", [this](const httplib::Request& req,
                                                           httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        // Two-phase commit: clear the DB flag FIRST, then remove
        // the file. If the flag write fails we surface a 500 and
        // never touch the file — agents continue to verify
        // against the existing bundle and the operator sees an
        // explicit error rather than a silent "file gone but
        // require still on" state (UP-4).
        if (runtime_config_store_) {
            auto rc = runtime_config_store_->set(plugin_signing::kPluginSigningRequiredKey, "false",
                                                 "system");
            if (!rc) {
                res.status = 500;
                res.set_header("HX-Retarget", "#plugin-signing-section");
                res.set_content("<span class=\"feedback-error\">Cannot clear "
                                "require flag: " +
                                    html_escape(rc.error()) +
                                    ". Trust bundle was not removed.</span>",
                                "text/html; charset=utf-8");
                audit_fn_(req, "plugin_signing.bundle.cleared", "failure", "PluginTrustBundle",
                          "trust-bundle", "require-flag write failed: " + rc.error());
                return;
            }
        }
        auto path = trust_bundle_path();
        std::error_code ec;
        bool removed = std::filesystem::remove(path, ec);

        spdlog::info("Plugin trust bundle cleared (file {}, require flag reset)",
                     removed ? "removed" : "absent");
        audit_fn_(req, "plugin_signing.bundle.cleared", "success", "PluginTrustBundle",
                  "trust-bundle", removed ? "file removed" : "no file present");

        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Trust bundle cleared","level":"info"}})");
        res.set_content(render_plugin_signing_fragment(), "text/html; charset=utf-8");
    });

    // -- Plugin Code Signing: toggle require flag (admin) ---------------------
    sink.Post("/api/settings/plugin-signing/require", [this](const httplib::Request& req,
                                                             httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        // HTML checkbox semantics: present-and-"true" = required;
        // absent = not required. Reuse the form parser the rest
        // of settings uses.
        const std::string val = extract_form_value(req.body, "required");
        const std::string new_val = (val == "true" || val == "on") ? "true" : "false";
        if (runtime_config_store_) {
            auto rc = runtime_config_store_->set(plugin_signing::kPluginSigningRequiredKey, new_val,
                                                 "ui");
            if (!rc) {
                res.status = 500;
                res.set_header("HX-Retarget", "#plugin-signing-section");
                res.set_content("<span class=\"feedback-error\">" + html_escape(rc.error()) +
                                    "</span>",
                                "text/html; charset=utf-8");
                return;
            }
        }
        audit_fn_(req, "plugin_signing.require.changed", "success", "RuntimeConfig",
                  plugin_signing::kPluginSigningRequiredKey, new_val);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Require flag updated","level":"success"}})");
        res.set_content(render_plugin_signing_fragment(), "text/html; charset=utf-8");
    });

    // -- Plugin Code Signing: distribution endpoint (v1, FROZEN) -------------
    //
    // #4144 review fix (external colleague review, BLOCKING, confirmed
    // against docs/api-versioning-policy.md by direct fetch): this route
    // predates #4028 (present since the F2 OpenAPI backfill), and #4028's
    // hardening reshaped its response envelope (flat body -> data/meta) and
    // added new fields/error codes IN PLACE at this same /api/v1/ path — a
    // breaking change per the policy's own "changing an error envelope's
    // shape" clause, shipped with no version bump, no deprecation cycle, and
    // no ADR-1005 exception-ledger entry. The policy's narrow
    // security-tightening carve-out doesn't apply here (it requires a
    // CHANGELOG Security entry citing a tracked vulnerability; this PR's own
    // changelog carries a SEPARATE .security.md fragment for its actual
    // security fix — the ClickHouse sanitizer — proving the classification
    // was deliberate, not an oversight).
    //
    // Fix: this handler is now FROZEN at exactly its pre-#4028 shape (see
    // git show <pre-#4028 SHA>:server/core/src/settings_routes.cpp for the
    // byte-for-byte source) — flat body, admin_fn_ gate, no audit call, the
    // old ad hoc error envelope. All of #4028's hardening (RBAC securable,
    // audit-fail-closed, A4 envelope, new fields, the TOCTOU fix) lives
    // ONLY at GET /api/v2/agent/plugin-policy below. Per
    // docs/api-versioning-policy.md's deprecation cycle: this v1 route is
    // formally deprecated (see changelog.d/4144-plugin-policy-v1-deprecated
    // .deprecated.md + docs/user-manual/upgrading.md) and stays live for the
    // full window (>= 90 days AND >= one intervening feature release) before
    // removal.
    sink.Get("/api/v1/agent/plugin-policy", [this](const httplib::Request& req,
                                                   httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        auto disk = read_on_disk_bundle();
        const bool required =
            runtime_config_store_ &&
            runtime_config_store_->get_value(plugin_signing::kPluginSigningRequiredKey) == "true";

        // Bundle absent → 200 success-shape with enabled=false.
        // Status code 404 was misleading: "no bundle uploaded" is
        // a normal operational state, not a fetch failure
        // (CONS-B1 part 2).
        if (!disk) {
            nlohmann::json out;
            out["enabled"] = false;
            out["required"] = required;
            out["trust_bundle_pem"] = "";
            res.set_content(out.dump(), "application/json");
            return;
        }
        if (!disk->has_value()) {
            // A4 envelope — same shape as every other error site
            // (auth_routes, rest_api_v1, etc.).
            res.status = 500;
            res.set_content(detail::a4_error(res, "Trust bundle on disk is unreadable"),
                            "application/json");
            return;
        }

        // Re-read the file so the response carries the actual
        // bytes, not a regenerated copy.
        std::ifstream f(trust_bundle_path(), std::ios::binary);
        std::string pem((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        nlohmann::json out;
        out["enabled"] = true;
        out["required"] = required;
        out["trust_bundle_pem"] = pem;
        out["cert_count"] = disk->value().cert_count;
        out["sha256"] = disk->value().sha256_hex;
        res.set_content(out.dump(), "application/json");
    });

    // -- Plugin Code Signing: distribution endpoint (v2) ----------------------
    //
    // Returns the current trust bundle and require flag as JSON for
    // out-of-band distribution to agents (operators curl this into
    // /etc/yuzu/plugin-trust-bundle.pem on each agent host, then pass
    // --plugin-trust-bundle to the agent). Future automatic agent-side
    // fetch will use the same shape.
    //
    // #4028 — HARDENED onto the A4 envelope + the shared
    // settings_model::build_plugin_signing_settings builder (the SAME
    // builder the /fragments/settings/plugin-signing HTML fragment calls)
    // rather than duplicating a second bespoke JSON shape for this route.
    // This route stays the SUPERSET over the fragment's own data: it alone
    // adds `trust_bundle_pem` (the raw bundle bytes), applied as an explicit
    // override below rather than via the builder's own omit-when-empty
    // default (the fragment renderer passes an empty string on purpose so
    // the field is absent there).
    //
    // #4144 review fix: promoted to /api/v2/ — see the v1 handler above's
    // comment for why. #4144 ALSO fixed the TOCTOU the earlier #4028 fix
    // round only partially closed (Important finding, confirmed by direct
    // source read): the old two-read design (read_on_disk_bundle() for
    // stats, a SEPARATE ifstream re-read for the raw PEM bytes) guarded
    // against the bundle being DELETED between the two reads, but not
    // REPLACED (the upload handler does write-temp-then-atomic-rename(), so
    // a second read against a concurrently-replaced file simply succeeds —
    // against the NEW file). That let a response pair the OLD read's
    // sha256/cert_count/subjects with the NEW read's trust_bundle_pem bytes,
    // defeating the integrity property (sha256 describes trust_bundle_pem)
    // this route exists to provide. Fixed: ONE read of the raw bytes,
    // validate_trust_bundle_pem() derives cert_count/sha256/subjects from
    // THOSE SAME bytes — sha256 and trust_bundle_pem can no longer disagree,
    // by construction.
    //
    // Authorization: PluginSigning:Read (dedicated securable, minted by
    // #4028 — Administrator-only via the rbac_store.cpp seed, floored in
    // authz_topology_floor.hpp so an RBAC-off deployment stays admin-gated).
    // That flooring alone is NOT the same practical posture the prior
    // admin_fn_ (require_admin) gate had for an MCP-tier token: require_admin
    // rejects every mcp_tier session outright regardless of role, while the
    // topology floor's legacy-role fallback admits an admin-owned MCP token
    // exactly like an interactive admin session (mcp_policy.hpp's tier_allows()
    // comment). The actual parity fix is at that chokepoint: TlsConfig/
    // PluginSigning/ServerConfig/AnalyticsConfig are denied at every MCP tier
    // there, so an MCP token 403s before it ever reaches this route's
    // perm_fn_ call. The bundle PEM holds X.509 certificates (no private
    // keys) so the security
    // blast radius of disclosure is small, but a non-admin token holder
    // learning when the trust anchor rotates (sha256 changes) is useful
    // reconnaissance for a supply-chain attacker. CC6.1 least-privilege
    // requires we restrict even read access to security-critical config to
    // admin principals (governance hardening round 1: sec-LOW-4 / UP-13 /
    // CC6.1) — now also audited fail-closed (§4) under the
    // `settings.plugin_signing.read` verb.
    sink.Get("/api/v2/agent/plugin-policy", [this](const httplib::Request& req,
                                                   httplib::Response& res) {
        if (!perm_fn_(req, res, "PluginSigning", "Read"))
            return;
        if (!detail::emit_behavioral_audit(audit_read_fn_, req, res, "settings.plugin_signing.read",
                                           "success", "PluginSigning", "trust_bundle",
                                           "agent plugin-policy fetch")) {
            res.status = 503;
            res.set_content(detail::a4_error(res,
                                             "audit subsystem unavailable; refusing to "
                                             "serve settings data without durable evidence",
                                             detail::A4ErrorOpts{
                                                 .retry_after_ms = 5000,
                                                 .remediation = "retry after the audit subsystem "
                                                                "recovers"}),
                            "application/json");
            return;
        }

        // #4028 fix-round finding UP-3/CH-2 (governance Gate 4/5, re-derived
        // by sre/compliance-officer/enterprise-readiness): this route's
        // `required` field IS the deliverable an operator or automation
        // polls to learn the require-signature state -- `get_value()`
        // collapsed a genuine runtime_config_store read failure to "",
        // identical to a healthy "not required" (I3: the caller cannot
        // tell degraded from healthy). This flag is a status RECORD only
        // -- no server-side check consumes it today (an earlier round of
        // this fix wrongly cited ProductPackStore::require_signed_packs_
        // here, which governs YAML product-pack content, a different
        // artifact from compiled plugin binaries -- consistency-auditor's
        // Gate 8 catch; see the corrected runtime_config_store.hpp file
        // header). Plugin-binary signature verification, where
        // configured, is local to each agent via its own
        // --plugin-require-signature/--plugin-trust-bundle flags. So this
        // is a display-honesty fix, not an enforcement-bypass fix: a
        // degraded read now fails the REQUEST closed (503) rather than
        // answer with a value it cannot stand behind. The dashboard
        // fragment renderer above applies the identical `get()` switch --
        // keep both in sync.
        bool required = false;
        if (runtime_config_store_) {
            auto rc = runtime_config_store_->get(plugin_signing::kPluginSigningRequiredKey);
            if (!rc.has_value()) {
                res.status = 503;
                res.set_content(
                    detail::a4_error(
                        res,
                        "runtime config store unavailable; plugin-signing required status "
                        "could not be determined",
                        detail::A4ErrorOpts{
                            .retry_after_ms = 5000,
                            .remediation =
                                "Retry shortly; if this persists, check Postgres connectivity "
                                "for the runtime_config_store schema. This flag is a status "
                                "record only -- no server-side check consumes it, and "
                                "plugin-binary verification (where an agent is configured for "
                                "it, via that agent's own local flags) is unaffected by this "
                                "outage."}),
                    "application/json");
                return;
            }
            required = rc->has_value() && rc->value().value == "true";
        }

        // #4144 review fix: ONE filesystem read for both the raw PEM bytes
        // and the derived stats — see this route's header comment above for
        // the TOCTOU this closes. Bundle absent (does not exist on disk) is
        // a normal operational state (CONS-B1 part 2): falls through with
        // enabled=false, empty pem.
        std::error_code ec;
        auto bundle_path = trust_bundle_path();
        std::optional<std::expected<plugin_signing::TrustBundleStats, std::string>> stats;
        std::string pem;
        if (std::filesystem::exists(bundle_path, ec)) {
            std::ifstream f(bundle_path, std::ios::binary);
            if (!f) {
                // Existed a moment ago (exists() above); a concurrent
                // upload/clear removed it before this open() — same
                // "changed while serving this request" fail-closed posture
                // #4028 introduced, just guarding the (now sole) read.
                res.status = 503;
                res.set_content(
                    detail::a4_error(
                        res, "trust bundle changed while serving this request",
                        detail::A4ErrorOpts{
                            .retry_after_ms = 1000,
                            .remediation = "retry -- the bundle was modified concurrently"}),
                    "application/json");
                return;
            }
            pem.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
            stats = plugin_signing::validate_trust_bundle_pem(pem);
            if (!stats->has_value()) {
                // Bundle unreadable (exists on disk, failed to parse) → 500.
                res.status = 500;
                res.set_content(detail::a4_error(res, "Trust bundle on disk is unreadable"),
                                "application/json");
                return;
            }
        }
        auto data = settings_model::build_plugin_signing_settings(required, stats);
        data["trust_bundle_pem"] = pem; // superset field — always present on this route alone
        res.set_content(settings_ok_envelope(std::move(data)).dump(), "application/json");
    });

    sink.Get("/fragments/settings/nvd",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_nvd_fragment(), "text/html; charset=utf-8");
             });

    sink.Get("/fragments/settings/directory",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (!admin_fn_(req, res))
                     return;
                 res.set_content(render_directory_fragment(), "text/html; charset=utf-8");
             });

    // -- Settings API: TLS toggle (HTMX POST) ---------------------------------
    sink.Post("/api/settings/tls", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto val = extract_form_value(req.body, "tls_enabled");
        cfg_->tls_enabled = (val == "true");
        spdlog::info("TLS setting changed to {} (restart required)",
                     cfg_->tls_enabled ? "enabled" : "disabled");
        res.set_header("HX-Retarget", "#tls-section");
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"The mTLS value shown changed. It is not saved; the start-up flags decide.","level":"info"}})");
        res.set_content(render_tls_fragment(), "text/html; charset=utf-8");
    });

    // -- Settings API: Certificate upload (admin only, multipart) --------------
    sink.Post("/api/settings/cert-upload", [this](const httplib::Request& req,
                                                  httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        std::string type;
        std::string content;

        if (req.has_param("type")) {
            type = req.get_param_value("type");
        }

        if (SETTINGS_REQ_HAS_FILE(req, "file")) {
            content = SETTINGS_REQ_GET_FILE(req, "file").content;
        }

        if (type.empty() || content.empty()) {
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">Type and file are required.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto cert_dir = cert_dir_override_.empty() ? auth::default_cert_dir() : cert_dir_override_;
        std::error_code ec;
        cert_upload::create_cert_dir(cert_dir, ec);
        if (ec) {
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Cannot create cert directory.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        std::string out_name;
        if (type == "cert")
            out_name = "server.pem";
        else if (type == "key")
            out_name = "server-key.pem";
        else if (type == "ca")
            out_name = "ca.pem";
        else {
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">Type must be cert, key, or ca.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto out_path = cert_dir / out_name;
        if (!cert_upload::write_cert_file(cert_dir, out_name, type == "key", content)) {
            audit_fn_(req, "cert.upload", "failure", "Certificate", type, "write failed");
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Cannot write cert file.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        if (type == "cert")
            cfg_->tls_server_cert = out_path;
        else if (type == "key")
            cfg_->tls_server_key = out_path;
        else if (type == "ca")
            cfg_->tls_ca_cert = out_path;

        spdlog::info("Certificate uploaded: {} -> {}", type, out_path.string());
        audit_fn_(req, "cert.upload", "success", "Certificate", type, "");

        res.set_header("HX-Retarget", "#tls-section");
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Certificate uploaded","level":"success"}})");
        res.set_content(render_tls_fragment(), "text/html; charset=utf-8");
    });

    // -- Settings API: Paste PEM content (admin only, HTMX) --------------------
    sink.Post("/api/settings/cert-paste", [this](const httplib::Request& req,
                                                 httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        auto type = extract_form_value(req.body, "type");
        auto content = extract_form_value(req.body, "content");

        if (type.empty() || content.empty()) {
            res.status = 400;
            res.set_header("HX-Retarget", "#tls-feedback");
            res.set_content(
                "<span class=\"feedback-error\">Type and PEM content are required.</span>",
                "text/html; charset=utf-8");
            return;
        }

        if (content.size() > 65536) {
            res.status = 400;
            res.set_header("HX-Retarget", "#tls-feedback");
            res.set_content(
                "<span class=\"feedback-error\">PEM content too large (max 64 KB).</span>",
                "text/html; charset=utf-8");
            return;
        }

        if (content.find("-----BEGIN") == std::string::npos ||
            content.find("-----END") == std::string::npos) {
            res.status = 400;
            res.set_header("HX-Retarget", "#tls-feedback");
            res.set_content("<span class=\"feedback-error\">Invalid PEM: must contain -----BEGIN "
                            "and -----END markers.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        std::erase(content, '\r');

        std::string out_name;
        if (type == "cert")
            out_name = "server.pem";
        else if (type == "key")
            out_name = "server-key.pem";
        else if (type == "ca")
            out_name = "ca.pem";
        else {
            res.status = 400;
            res.set_header("HX-Retarget", "#tls-feedback");
            res.set_content("<span class=\"feedback-error\">Type must be cert, key, or ca.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto cert_dir = cert_dir_override_.empty() ? auth::default_cert_dir() : cert_dir_override_;
        std::error_code ec;
        cert_upload::create_cert_dir(cert_dir, ec);
        if (ec) {
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Cannot create cert directory.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto out_path = cert_dir / out_name;
        if (!cert_upload::write_cert_file(cert_dir, out_name, type == "key", content)) {
            audit_fn_(req, "cert.paste", "failure", "Certificate", type, "write failed");
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Cannot write cert file.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        if (type == "cert")
            cfg_->tls_server_cert = out_path;
        else if (type == "key")
            cfg_->tls_server_key = out_path;
        else if (type == "ca")
            cfg_->tls_ca_cert = out_path;

        spdlog::info("Certificate pasted: {} -> {}", type, out_path.string());
        audit_fn_(req, "cert.paste", "success", "Certificate", type, "");

        res.set_header("HX-Retarget", "#tls-section");
        res.set_header(
            "HX-Trigger",
            R"({"showToast":{"message":"Certificate saved from paste","level":"success"}})");
        res.set_content(render_tls_fragment(), "text/html; charset=utf-8");
    });

    // -- Settings API: OIDC configuration (admin only, HTMX) -------------------
    sink.Post("/api/settings/oidc", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        // admin_fn_ admits a JIT-elevated session, but the sign-in provider (issuer, client,
        // admin group) decides who becomes a STANDING administrator at the next SSO login, so
        // an elevated session must not change it. Same own-role rule as the role-change route.
        const auto caller = auth_fn_(req, res);
        if (!caller) {
            res.status = 401;
            return;
        }
        if (caller->role != auth::Role::admin) {
            audit_fn_(req, "oidc.configure", "denied", "OidcConfig", "",
                      "elevated_session_oidc_change_blocked");
            res.status = 403;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Changing sign-in provider settings needs your own administrator role, not an elevation","level":"error"}})");
            res.set_content(detail::a4_error(res, "Changing sign-in provider settings needs your "
                                                  "own administrator role, not a temporary "
                                                  "elevation"),
                            "application/json");
            return;
        }

        // Trimmed: the start-up flag path trims admin_group, this one did not, and a trailing
        // space silently demotes every SSO admin at their next sign-in.
        auto trimmed = [&](const char* key) {
            auto v = extract_form_value(req.body, key);
            const auto b = v.find_first_not_of(" \t\r\n");
            if (b == std::string::npos)
                return std::string{};
            return v.substr(b, v.find_last_not_of(" \t\r\n") - b + 1);
        };
        auto issuer = trimmed("issuer");
        auto client_id = trimmed("client_id");
        auto client_secret = extract_form_value(req.body, "client_secret");
        auto redirect_uri = trimmed("redirect_uri");
        auto admin_group = trimmed("admin_group");
        auto skip_tls_verify = extract_form_value(req.body, "skip_tls_verify");

        // The dashboard's htmx config does not swap a 4xx body (see the 503 branch of the DEX
        // routing save), so each refusal below also carries a toast: without it Save would show
        // nothing and nothing would be stored.
        if (issuer.empty() || client_id.empty()) {
            res.status = 400;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Issuer URL and Client ID are required","level":"error"}})");
            res.set_content(render_directory_fragment("Issuer URL and Client ID are required."),
                            "text/html; charset=utf-8");
            return;
        }
        // A provider without a redirect_uri never fetches discovery and /auth/oidc/start answers
        // 500, so a blank value is a configuration that cannot sign in: refuse it here rather than
        // report a saved one. (Only the startup flag path fills in a localhost default.)
        if (redirect_uri.find_first_not_of(" \t\r\n") == std::string::npos) {
            res.status = 400;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Redirect URI is required: enter the callback URL registered at the IdP","level":"error"}})");
            res.set_content(
                render_directory_fragment("Redirect URI is required: enter the callback URL "
                                          "registered at the IdP (https://<server>/auth/callback)."),
                "text/html; charset=utf-8");
            return;
        }

        // Retirement of the provider this save replaces. Declared BEFORE the save lock below so
        // that, destroyed in reverse order, it runs AFTER the lock is released: a retire() that
        // has to wait (more than kMaxRetired providers each still in a request) then delays only
        // this reply, never another save's read-modify-write.
        struct RetireOnExit {
            std::unique_ptr<oidc::OidcProvider> unpublished;
            ~RetireOnExit() {
                // retire() can throw (allocation, a mutex failure) and a destructor is
                // implicitly noexcept, so an escaping exception would terminate the server. The
                // provider is owned either by retire()'s by-value parameter (destroyed on
                // unwind, which waits for its leases and never leaks) or by the retirement list,
                // so swallowing here cannot lose or double-free it.
                try {
                    oidc::OidcProvider::retire(std::move(unpublished));
                } catch (const std::exception& e) {
                    // Nothing was lost, but the retirement bound did not run: say so.
                    try {
                        spdlog::error("OIDC settings save: retiring the replaced provider failed "
                                      "({}); the provider is destroyed or kept on the list, "
                                      "never lost",
                                      e.what());
                    } catch (...) {
                    }
                } catch (...) {
                }
            }
        } retire_on_exit;

        // One save at a time. Reading the stored secret ("leave it alone" when the field is
        // blank), building the provider, swapping it in and persisting are one unit: two
        // interleaved saves could otherwise leave the live provider on one secret and the store
        // on another, both reporting success. Sign-ins never take this mutex.
        std::lock_guard save_lock(oidc_save_mu_);

        // The redaction placeholder is not a credential. It reaches this handler when an
        // operator copies it out of the startup log or a config.update audit detail -- the
        // two surfaces that emit it. GET /api/config is NOT one of them: it omits a
        // secret's value rather than substituting a placeholder. So an exact one is treated
        // like a blank field, meaning "leave the stored secret alone". Without that the
        // store still refuses it further down -- but by then cfg_ and the live provider
        // have already been updated, so the two would diverge behind a "saved" toast.
        //
        // The predicate here and the one at the sink are deliberately DIFFERENT, and both
        // are needed. This one is EXACT: only the bare placeholder means "unchanged" (the
        // form renders the field with `value=""` unconditionally, so the literal never
        // originates here -- only the greyed placeholder ATTRIBUTE varies with whether a
        // secret is stored, and an attribute is never submitted). A secret that merely
        // CONTAINS the token falls through on purpose -- the sink refuses it and the
        // failure branch below tells the operator. Clearing it here instead discarded a
        // real credential and reported SAVED, the same false-success this change exists to
        // remove (found by four reviewers). The sink's predicate is the broad CONTAINMENT
        // one, and it covers every other caller (PUT /api/config included).
        if (is_exactly_redaction_placeholder(client_secret))
            client_secret.clear();
        std::string stored_secret;
        {
            // No writer-gate pass here: this thread holds `oidc_save_mu_`, and only the holder of
            // that mutex ever raises a ticket, so none can be outstanding.
            std::shared_lock oidc_lock(*oidc_mu_);
            stored_secret = cfg_->oidc_client_secret;
        }
        auto effective_secret = client_secret.empty() ? stored_secret : client_secret;
        bool skip_tls = (skip_tls_verify == "true");

        std::unique_ptr<oidc::OidcProvider> new_provider;
        try {
            oidc::OidcConfig oidc_cfg;
            oidc_cfg.issuer = issuer;
            oidc_cfg.client_id = client_id;
            oidc_cfg.client_secret = effective_secret;
            oidc_cfg.redirect_uri = redirect_uri;
            oidc_cfg.admin_group_id = admin_group;
            oidc_cfg.skip_tls_verify = skip_tls;
            // OS-level egress switch: copied from the server config, never from the request.
            oidc_cfg.allow_private_networks = cfg_->oidc_allow_private_networks;
            // Same for the NAT64 declaration (--oidc-nat64-prefix); validated at startup, so an
            // unparsable value here can only mean a Config built outside main.cpp: fail closed.
            if (auto prefixes = oidc::egress::parse_nat64_prefix_list(cfg_->oidc_nat64_prefixes))
                oidc_cfg.nat64_prefixes = std::move(*prefixes);
            else
                throw std::runtime_error("the server's --oidc-nat64-prefix value is invalid");
            // ADR-2001 §1 gap (Task 2 follow-up): this hot-reload path builds its
            // own local OidcConfig and previously left scim_link_claim at its
            // struct default ("sub"), silently reverting an operator's
            // `--oidc-scim-link-claim oid` (Entra) to `sub` the moment they saved
            // ANY OIDC setting via this form — until the next process restart
            // re-read the flag. Mirrors server.cpp's boot-time wiring
            // (`oidc_cfg.scim_link_claim = cfg_.oidc_scim_link_claim;`).
            oidc_cfg.scim_link_claim = cfg_->oidc_scim_link_claim;
            if (skip_tls)
                spdlog::warn(
                    "OIDC TLS certificate verification DISABLED — do not use in production");

            new_provider = std::make_unique<oidc::OidcProvider>(std::move(oidc_cfg));
        } catch (const std::exception& e) {
            spdlog::error("OIDC provider reinit failed: {}", e.what());
            res.status = 500;
            // htmx swaps neither 4xx nor 5xx, so a toast is the only thing the operator sees.
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"OIDC provider could not be initialised; see the server log","level":"error"}})");
            res.set_content(
                render_directory_fragment(std::string("OIDC init failed: ") + e.what()),
                "text/html; charset=utf-8");
            return;
        }

        // The swap holds the exclusive lock only for these assignments: sign-ins keep the
        // provider they started with through a lease and run their network I/O without the
        // lock, so this does not wait for them. The unpublished provider goes to
        // `retire_on_exit` (declared above, before the save lock), so it is retired when this
        // handler exits, after the settings are persisted and the response is built and after
        // the save lock is released; it is destroyed by the first later retirement or drain once
        // its last in-flight request has finished (releasing the last lease does not destroy it).
        {
            // Writer priority (UP-13): readers wait at the gate while this save asks for the lock.
            yuzu::server::oidc::OidcWriterGate::Ticket writer_ticket;
            std::unique_lock lock(*oidc_mu_);
            writer_ticket.release(); // owned: readers may queue on the lock again
            cfg_->oidc_issuer = issuer;
            cfg_->oidc_client_id = client_id;
            cfg_->oidc_client_secret = effective_secret;
            cfg_->oidc_redirect_uri = redirect_uri;
            cfg_->oidc_admin_group = admin_group;
            cfg_->oidc_skip_tls_verify = skip_tls;
            retire_on_exit.unpublished = std::move(*oidc_provider_);
            *oidc_provider_ = std::move(new_provider);
            // #4160: keep the provider gauges truthful across a runtime reconfigure
            // (they are otherwise only written at boot). Same publisher as server.cpp.
            if (metrics_registry_) {
                publish_oidc_provider_gauges(*metrics_registry_, oidc_config_complete(*cfg_),
                                             *oidc_provider_ && (*oidc_provider_)->is_enabled());
            }
        }
        spdlog::info("OIDC provider reinitialized via Settings UI (issuer={})", issuer);

        std::vector<std::string> persist_errors;
        // NO silent else. Guarding the whole persist block on is_open() and falling
        // through to the success toast is the same false-success this fold exists to
        // remove -- a degraded store would report "saved" for a save that never
        // happened. A null store is recorded as an error here; a store that is merely
        // not open reports itself, because every set() below returns "store not open"
        // and the failure branch renders it (the DEX siblings at :3300/:3351 already
        // rely on that and carry no is_open() guard).
        if (!runtime_config_store_) {
            persist_errors.emplace_back("store: runtime configuration store unavailable");
        } else {
            // The caller resolved above: the provider is already swapped, so the save and its
            // audit row must not depend on a second lookup.
            const std::string who = caller->username;
            // Every result is observed. `set()` is [[nodiscard]] for this reason: a
            // discarded rejection reported "saved" for a write the store refused.
            auto note = [&](const char* k, std::expected<void, std::string> r) {
                if (!r)
                    persist_errors.push_back(std::string(k) + ": " + r.error());
            };
            note("oidc_issuer", runtime_config_store_->set("oidc_issuer", issuer, who));
            note("oidc_client_id", runtime_config_store_->set("oidc_client_id", client_id, who));
            if (!client_secret.empty())
                note("oidc_client_secret",
                     runtime_config_store_->set("oidc_client_secret", client_secret, who));
            note("oidc_redirect_uri",
                 runtime_config_store_->set("oidc_redirect_uri", redirect_uri, who));
            note("oidc_admin_group",
                 runtime_config_store_->set("oidc_admin_group", admin_group, who));
            note("oidc_skip_tls_verify",
                 runtime_config_store_->set("oidc_skip_tls_verify", skip_tls ? "true" : "false", who));
        }

        if (!persist_errors.empty()) {
            // The live provider is already swapped in, but the store refused part of the
            // write, so the running config and the persisted config disagree and a restart
            // would silently revert. Say so instead of reporting success.
            // Every component is a hardcoded key plus a fixed error literal -- no value
            // is ever in here -- so there is no disclosure reason to collapse the list,
            // and collapsing it discarded WHICH key failed from the one audit row that
            // documents a partial persist.
            std::string joined;
            for (const auto& e : persist_errors) {
                if (!joined.empty())
                    joined += ", ";
                joined += e;
            }
            audit_fn_(req, "oidc.configure", "failure", "OidcConfig", issuer,
                      "persist failed: " + joined);
            res.set_content(
                render_directory_fragment(
                    "OIDC applied to the running server, but these settings could NOT be "
                    "saved: " +
                    joined +
                    ". Any other settings in this form WERE saved, so the stored "
                    "configuration is now inconsistent with the running server. Fix the "
                    "cause and save again."),
                "text/html; charset=utf-8");
            return;
        }

        audit_fn_(req, "oidc.configure", "success", "OidcConfig", issuer, "");

        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"OIDC configuration saved","level":"success"}})");
        res.set_content(render_directory_fragment(), "text/html; charset=utf-8");
    });

    // -- Settings API: OIDC test connection (admin only, HTMX) -----------------
    sink.Post("/api/settings/oidc/test", [this](const httplib::Request& req,
                                                httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;

        auto issuer = extract_form_value(req.body, "issuer");
        auto skip_tls_str = extract_form_value(req.body, "skip_tls_verify");
        // Copy the two saved values under the shared lock (a save writes them under the unique
        // lock); the network I/O below runs without it.
        bool saved_skip_tls = false;
        bool allow_private = false; // OS-level egress switch; never read from the form
        std::string nat64_text;     // OS-level NAT64 declaration; never read from the form
        std::string saved_issuer;
        {
            yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
            std::shared_lock lock(*oidc_mu_);
            saved_skip_tls = cfg_->oidc_skip_tls_verify;
            allow_private = cfg_->oidc_allow_private_networks;
            nat64_text = cfg_->oidc_nat64_prefixes;
            saved_issuer = cfg_->oidc_issuer;
        }
        bool skip_tls = (skip_tls_str == "true") || saved_skip_tls;

        if (issuer.empty())
            issuer = std::move(saved_issuer);

        if (issuer.empty()) {
            res.set_content("<span class=\"feedback-error\">Enter an Issuer URL first.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        audit_fn_(req, "oidc.test", "attempt", "OidcConfig", issuer, "");

        // The login's own path: the same bounded GET and the same document validation
        // (issuer match, absolute endpoints on the issuer's scheme) a login applies.
        const auto fail = [&res](const std::string& what) {
            res.set_content("<span class=\"feedback-error\">" + html_escape(what) + "</span>",
                            "text/html; charset=utf-8");
        };
        const auto nat64 = oidc::egress::parse_nat64_prefix_list(nat64_text);
        if (!nat64) {
            fail("The server's --oidc-nat64-prefix value is invalid; fix it and restart.");
            return;
        }
        auto doc = oidc::OidcProvider::fetch_discovery_document(
            issuer, skip_tls, allow_private, oidc::OidcProvider::kHttpOperationTimeoutMs, *nat64);
        if (!doc) {
            fail("Discovery failed: " + doc.error());
            return;
        }
        auto jwks_body = oidc::OidcProvider::http_get_bounded(
            doc->jwks_uri, skip_tls, allow_private, oidc::OidcProvider::kHttpOperationTimeoutMs,
            *nat64);
        if (!jwks_body) {
            fail("Discovery succeeded but the JWKS could not be fetched: " + jwks_body.error());
            return;
        }
        auto keys = oidc::OidcProvider::parse_jwks(*jwks_body);
        if (!keys || keys->empty()) {
            fail("Discovery succeeded but the JWKS has no usable signing keys" +
                 (keys ? std::string(" (an RSA key under 2048 bits, or with an unusable exponent, is "
                                 "skipped; the server log names it)")
                       : ": " + keys.error()));
            return;
        }
        res.set_content("<span class=\"feedback-ok\">"
                        "Connected &#x2014; discovered authorization, token and JWKS endpoints; " +
                            std::to_string(keys->size()) + " signing key" +
                            (keys->size() == 1 ? "" : "s") + "</span>",
                        "text/html; charset=utf-8");
    });

    // -- Settings API: User management (admin only, HTMX) ----------------------
    sink.Post("/api/settings/users", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session) {
            // Match DELETE defensive branch — see GET handler comment.
            res.status = 401;
            return;
        }
        // Same-site gate (audited_write.hpp rule 1): a cookie-authorised create must name this
        // site, before the body is read.
        if (refuse_cross_site(req, res, *session, "/api/settings/users"))
            return;
        if (session->username.empty()) {
            spdlog::error("POST /api/settings/users: session has empty username; "
                          "refusing to upsert (likely upstream auth misconfiguration)");
            res.status = 500;
            return;
        }
        auto username = extract_form_value(req.body, "username");
        auto password = extract_form_value(req.body, "password");

        // C1 FIX: Role parameter is IGNORED on user creation.
        // New users are ALWAYS created as 'user' role. To change a user's
        // role, use the dedicated POST /api/settings/users/:username/role
        // endpoint (enhanced audit logging, session invalidation).
        // This prevents privilege escalation where a compromised admin
        // silently creates additional admin accounts.
        auth::Role role = auth::Role::user;

        if (username.empty() || password.empty()) {
            res.status = 400;
            no_store_private(res);
            res.set_content(render_users_fragment(session->username) +
                                "<script>document.getElementById('user-feedback')."
                                "className='feedback feedback-error';"
                                "document.getElementById('user-feedback').textContent='"
                                "Username and password required.';</script>",
                            "text/html; charset=utf-8");
            return;
        }

        // H1 FIX: Validate username format (alphanumeric + ._- only, no ':'). A name made only
        // of dots is refused too: a browser resolves "." and ".." out of a request path, so such
        // an account could never be addressed (removed, or have its role changed) by URL.
        if (!is_valid_username(username) || username.find_first_not_of('.') == std::string::npos) {
            audit_fn_(req, "user.create", "denied", "User", username, "invalid_username");
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Invalid username: must be 1-64 chars, alphanumeric + ._- only","level":"error"}})");
            res.set_content(
                detail::a4_error(res, "Invalid username: must be 1-64 chars, alphanumeric + ._- "
                                       "only"),
                "application/json");
            return;
        }

        // #1837 governance follow-up — reserve the `oidc:`/`saml:`/`ad:` SSO-
        // principal namespace prefixes on LOCAL user creation. Defense-in-
        // depth: is_valid_username's ':' rejection already makes the exact
        // stable principal string unconstructable here, but an explicit
        // reservation documents intent and survives a future charset change.
        if (is_reserved_identity_prefix(username)) {
            spdlog::warn("POST /api/settings/users: username '{}' uses a reserved SSO-principal "
                        "prefix — rejected",
                        ::yuzu::log_key_token(username));
            audit_fn_(req, "user.create", "denied", "User", username, "reserved_prefix");
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Username cannot begin with a reserved prefix: oidc:, saml:, or ad:","level":"error"}})");
            res.set_content(
                detail::a4_error(res, "Username cannot begin with a reserved prefix: oidc:, "
                                       "saml:, or ad:"),
                "application/json");
            return;
        }

        // #399: reject duplicate username on the create path.
        // #4068: a store ERROR is not "doesn't exist" - fail closed (503) instead of
        // proceeding to create on the strength of an unanswered lookup.
        const auto existing_role = auth_mgr_->get_user_role(username);
        if (!existing_role &&
            existing_role.error() == auth::AuthManager::GetUserRoleError::DbError) {
            spdlog::error("POST /api/settings/users: AuthDB lookup for '{}' failed - refusing "
                          "to create on an unanswered duplicate check",
                          ::yuzu::log_key_token(username));
            audit_fn_(req, "user.create", "failure", "User", username, "store_unavailable");
            respond_lifecycle_store_unavailable(
                res, "User store temporarily unavailable. No change was made; try again in a "
                     "few seconds.");
            return;
        }
        if (existing_role.has_value()) {
            spdlog::warn("POST /api/settings/users: username '{}' already exists — rejected",
                         username);
            audit_fn_(req, "user.create", "denied", "User", username, "duplicate_username");
            res.status = 409;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Username already exists","level":"error"}})");
            res.set_content(detail::a4_error(res, "Username already exists"),
                            "application/json");
            return;
        }
        // C1 FIX: this route CREATES users only — role is always 'user' on
        // creation, and an existing username was already refused (409) above,
        // so it can never change anyone's password (AuthDB::upsert_user is
        // INSERT-only). Role changes go through POST
        // /api/settings/users/:username/role; password changes go through the
        // #5342 REST v1 routes — POST /api/v1/users/me/password (self, proves
        // the current password) and POST /api/v1/users/{name}/password (admin
        // reset). The self-demotion guard is not needed on this path since new
        // users are always created as 'user' role.
        //
        // #5342: the over-max case gets its own message (the shared policy in
        // password_policy.hpp); upsert_user's `false` cannot distinguish it from
        // "too short".
        // Messages built from the shared policy constants (password_policy.hpp),
        // never a restated number that could drift from the check itself.
        if (auth::check_password_policy(password) == auth::PasswordPolicyVerdict::kTooLong) {
            audit_fn_(req, "user.create", "denied", "User", username, "too_long");
            const auto msg =
                std::format("Password must be at most {} bytes", auth::kMaxPasswordBytes);
            res.status = 400;
            res.set_header("HX-Trigger",
                           std::format(R"({{"showToast":{{"message":"{}","level":"error"}}}})", msg));
            res.set_content(detail::a4_error(res, msg), "application/json");
            return;
        }
        // Audit-first (ADR-0033 section 9, audited_write.hpp rule 2): no `attempted` row, no
        // new account. The outcome rows below are written after the change.
        if (!detail::audit_attempted(audit_read_fn_, req, res, "user.create", "User", username,
                                     "role=" + auth::role_to_string(role)))
            return;
        if (!auth_mgr_->upsert_user(username, password, role)) {
            // upsert_user's `false` is "too short" OR a store refusal. A password that already
            // passed the policy was refused by the store: the name is still held by a removed
            // (deactivated) account, or the store failed. Do not call that a weak password.
            if (auth::check_password_policy(password) == auth::PasswordPolicyVerdict::kOk) {
                spdlog::warn("POST /api/settings/users: create refused for '{}' "
                             "(name held by a removed account, or the user store failed)",
                             username);
                audit_fn_(req, "user.create", "denied", "User", username, "create_refused");
                const std::string msg =
                    "The account could not be created. The name may still belong to a removed "
                    "account, or the user store did not answer.";
                res.status = 409;
                res.set_header("HX-Trigger",
                               std::format(R"({{"showToast":{{"message":"{}","level":"error"}}}})", msg));
                res.set_content(detail::a4_error(res, msg), "application/json");
                return;
            }
            spdlog::warn("POST /api/settings/users: upsert rejected for '{}' "
                         "(weak_password — minimum {} bytes)",
                         username, auth::kMinPasswordBytes);
            audit_fn_(req, "user.create", "denied", "User", username, "weak_password");
            const auto msg =
                std::format("Password must be at least {} bytes", auth::kMinPasswordBytes);
            res.status = 400;
            res.set_header("HX-Trigger",
                           std::format(R"({{"showToast":{{"message":"{}","level":"error"}}}})", msg));
            res.set_content(detail::a4_error(res, msg), "application/json");
            return;
        }
        if (!auth_mgr_->save_config()) {
            spdlog::error("Failed to save config after user create");
        }
        std::string role_str = auth::role_to_string(role);
        spdlog::info("User '{}' created (role={})", username, role_str);
        // SOC 2 CC7.2: privileged user lifecycle operations must appear
        // in audit_store, not just spdlog (governance Gate 6 CO-1).
        // The change is made: a lost outcome row keeps the 2xx but marks Sec-Audit-Failed
        // (audited_write.hpp); the `attempted` row stands either way.
        (void)detail::emit_behavioral_audit(audit_read_fn_, req, res, "user.create", "success",
                                            "User", username, "role=" + role_str);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"User created","level":"success"}})");
        no_store_private(res);
        res.set_content(render_users_fragment(session->username), "text/html; charset=utf-8");
    });

    sink.Delete(R"(/api/settings/users/(.+))", [this](const httplib::Request& req,
                                                      httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session) {
            // admin_fn_ already authenticated the caller; this branch is
            // defensive — if the two callbacks disagree there is a deeper
            // bug and we refuse to proceed rather than delete on a stale
            // or unresolvable session.
            res.status = 401;
            return;
        }
        // Same-site gate (audited_write.hpp rule 1): defence in depth behind the central
        // pre-routing gate, which already answered any cookie-session write before this handler
        // ran. This copy sits after the permission gate and before any state is read or changed.
        if (refuse_cross_site(req, res, *session, "/api/settings/users/{username}"))
            return;
        // PR2 — MFA step-up gate. Deleting a user destroys a principal;
        // require fresh MFA proof. Sits after admin_fn (no point step-
        // upping a non-admin) but before any state mutation.
        if (step_up_fn_ &&
            !step_up_fn_(req, res, *session, "DELETE /api/settings/users/{username}"))
            return;
        if (session->username.empty()) {
            // Defense-in-depth: an empty session->username would let
            // a hand-crafted DELETE against an empty-username row
            // succeed via the "" == "" comparison below. The root
            // cause of empty session->username is upstream (typically
            // OIDC mis-config returning empty preferred_username), but
            // the handler fails closed regardless. Governance Gate 4 UP-1.
            spdlog::error("DELETE /api/settings/users: session has empty username; "
                          "refusing to delete (likely upstream auth misconfiguration)");
            res.status = 500;
            return;
        }
        auto username = req.matches[1].str();
        // Username allowlist before any state mutation. Without this a
        // hand-crafted DELETE against `..%2Ffoo` or characters that
        // bypass URL canonicalisation reaches remove_user() with bytes
        // that should never have entered the user-store path.
        if (!is_valid_username(username)) {
            audit_fn_(req, "user.delete", "denied", "User", username, "invalid_username");
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Invalid username format","level":"error"}})");
            res.set_content(detail::a4_error(res, "Invalid username format"), "application/json");
            return;
        }
        // Self-deletion lockout guard (#397). Deleting the currently
        // authenticated operator — typically the sole admin on a single-
        // seat deployment — leaves the running server with zero usable
        // credentials until it is restarted against its on-disk config.
        // The UI suppresses the Remove button for the self row (#403),
        // but the handler must reject independently because a hand-
        // crafted HTTP DELETE bypasses the dashboard entirely.
        //
        // Shared comparison (rbac_admin_predicate.hpp's is_self_target) —
        // this is call site #1 of the third-call-site trigger named below.
        if (is_self_target(*session, username)) {
            spdlog::warn("User '{}' attempted to delete their own account via "
                         "/api/settings/users — rejected",
                         session->username);
            // SOC 2 CC7.2: rejected privileged operations must appear
            // in audit_store, not just spdlog (governance Gate 6 CO-1).
            // SIEM ingestion paths read audit events; spdlog rotation
            // alone is not the evidence chain.
            audit_fn_(req, "user.delete", "denied", "User", username, "self_delete_blocked");
            res.status = 403;
            // Toast wording must stay in sync with docs/user-manual/server-admin.md
            // and the CHANGELOG Fixed entry — operators search both.
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Cannot delete your own account","level":"error"}})");
            res.set_content(detail::a4_error(res, "Cannot delete your own account"),
                            "application/json");
            return;
        }
        // Owner-delete guard (design doc §3.1, GOVERNANCE HARD PRECONDITION).
        // A user who owns an active engine principal must transfer that
        // ownership (via the engine-principal transfer-owner surface) before
        // their account can be deleted — otherwise the principal's audit
        // trail loses its named responsible human. FAIL CLOSED: once the
        // store is wired, treat `count_active_owned_by`'s nullopt
        // (store-unreachable / cannot verify) the SAME as ">0 owned" — both
        // block the delete. There is no downgrade path from "cannot verify"
        // to "safe to delete".
        //
        // G6 (governance hardening, security-guardian): a null
        // `engine_principal_store_` skips this guard entirely rather than
        // failing closed — deliberately, and ONLY defensible because it is
        // provably unreachable in production. server.cpp constructs
        // EnginePrincipalStore unconditionally whenever `pg_pool_` is set
        // (server.cpp's boot sequence, "EnginePrincipalStore — born-on-PG
        // identity store") and sets `startup_failed_ = true` — refusing to
        // start serving at all — if it fails to open; a live server
        // therefore NEVER reaches this handler with a null store. The null
        // path exists solely so `test_settings_routes_users.cpp`'s
        // pre-existing harness (which predates this feature and does not
        // wire an EnginePrincipalStore) keeps passing — see
        // SettingsOwnerDeleteHarness in test_engine_principal_lifecycle.cpp
        // for the wired-store coverage of the 409/nullopt paths themselves.
        // If a future change ever makes EnginePrincipalStore constructible
        // without a hard-fail boot path (e.g. an optional/feature-flagged
        // deployment mode), this skip becomes a real fail-open and MUST be
        // revisited — do not carry this comment forward unexamined.
        if (engine_principal_store_) {
            auto owned = engine_principal_store_->count_active_owned_by(username);
            if (!owned.has_value() || *owned > 0) {
                audit_fn_(req, "user.delete", "denied", "User", username,
                          owned.has_value() ? "owns_active_engine_principal"
                                             : "engine_store_unreachable");
                res.status = 409;
                res.set_header(
                    "HX-Trigger",
                    R"({"showToast":{"message":"Cannot delete: user owns an active engine )"
                    R"(principal — transfer ownership first","level":"error"}})");
                res.set_content(
                    detail::a4_error(res, "Cannot delete: user owns an active engine "
                                           "principal — transfer ownership first"),
                    "application/json");
                return;
            }
        }
        // #4966 - BEST-EFFORT early refusal, BEFORE any credential is revoked: if removing this
        // account would exhaust a protected administrator population right now, answer 409 with
        // nothing changed. This is advisory, not the authority: the read takes no lock, so a
        // concurrent grant removal or demotion can invalidate either answer, and the guard inside
        // `remove_user_checked` below still decides. `nullopt` (not answerable: no store wired or
        // a store fault) proceeds and lets that guard decide.
        if (auth_mgr_->would_strand_last_administrator(username).value_or(false)) {
            audit_fn_(req, "user.delete", "denied", "User", username,
                      "last_administrator_blocked");
            respond_last_administrator_refused(
                res, metrics_registry_,
                "Cannot delete: this account is the fleet's last administrator");
            return;
        }
        // Audit-first (ADR-0033 section 9, audited_write.hpp rule 2): no `attempted` row, no
        // credential revoke and no removal.
        if (!detail::audit_attempted(audit_read_fn_, req, res, "user.delete", "User", username,
                                     "remove account"))
            return;
        // ADR-2001 §§1,3 — credentials-FIRST revoke across the resolved
        // principal set (the deleted username + every OIDC identity linked
        // to it via SCIM, if any) BEFORE the account is removed. Mirrors
        // the SCIM deprovision seams' ordering and fail-closed posture:
        // `resolve_deprovision_principals_for_username` fails closed
        // (nullopt) only on a genuine link-lookup failure for a KNOWN SCIM
        // user — never on "not a SCIM user"/"SCIM store unwired", which
        // degrade to the slug-only set (see its doc comment).
        std::string revoke_detail;
        std::vector<std::string> erase_principals; // the post-commit erasure hook's set
        if (api_token_store_) {
            auto principals = resolve_deprovision_principals_for_username(scim_store_, username);
            if (!principals.has_value()) {
                spdlog::error("DELETE /api/settings/users: identity-link resolution failed for "
                             "'{}' — refusing to delete (a store blip must not read as \"no "
                             "linked identities to revoke\")",
                             username);
                audit_fn_(req, "user.delete", "failure", "User", username,
                         "identity_link_resolution_failed");
                res.status = 500;
                res.set_header(
                    "HX-Trigger",
                    R"({"showToast":{"message":"Failed to resolve linked identities — try )"
                    R"(again","level":"error"}})");
                res.set_content(
                    detail::a4_error(res, "Failed to resolve linked identities — try again"),
                    "application/json");
                return;
            }
            if (!api_token_store_->is_open()) {
                spdlog::error("DELETE /api/settings/users: ApiTokenStore unavailable — "
                             "refusing to delete '{}' without being able to revoke its "
                             "credentials",
                             username);
                audit_fn_(req, "user.delete", "failure", "User", username,
                         "api_token_store_unavailable");
                res.status = 503;
                res.set_header(
                    "HX-Trigger",
                    R"({"showToast":{"message":"Credential store unavailable — try )"
                    R"(again","level":"error"}})");
                res.set_content(detail::a4_error(res, "Credential store unavailable — try again"),
                                "application/json");
                return;
            }
            auto revoke_result =
                revoke_deprovision_credentials(*api_token_store_, *auth_mgr_, *principals);
            revoke_detail =
                "api_tokens_revoked=" + std::to_string(revoke_result.api_tokens_revoked) +
                " sessions_revoked=" + std::to_string(revoke_result.sessions_revoked) +
                " principals=" + std::to_string(principals->size()) +
                // Governance Gate 7 SHOULD fix (UP-5): enumerate the actual
                // principal strings, not just the count — mirrors the SCIM
                // seam's `revoke_linked_credentials_or_fail`.
                enumerate_principals_for_audit(*principals);
            if (!revoke_result.all_persisted()) {
                // #4772: the durable session DELETE is held to the same fail-closed contract
                // as the token revoke (a surviving session row is rehydrated by another
                // replica or after a restart).
                if (!revoke_result.api_tokens_persisted)
                    revoke_detail += " api_tokens_db_error=true";
                if (!revoke_result.sessions_persisted)
                    revoke_detail += " sessions_db_error=true";
                spdlog::error("DELETE /api/settings/users: the credential revoke did not "
                             "persist (api_tokens={}, sessions={}) for one or more principals "
                             "linked to '{}' — refusing to report a clean delete (ADR-2001 §3 "
                             "fail-closed)",
                             revoke_result.api_tokens_persisted, revoke_result.sessions_persisted,
                             username);
                audit_fn_(req, "user.delete", "partial", "User", username, revoke_detail);
                // A fixed literal from `failed_legs_phrase` (never user data), so it is safe
                // inside the HX-Trigger JSON below.
                const std::string what(failed_legs_phrase(revoke_result));
                res.status = 500;
                res.set_header("HX-Trigger",
                               R"({"showToast":{"message":"Failed to revoke )" + what +
                                   R"( for one or more linked identities — try again",)"
                                   R"("level":"error"}})");
                res.set_content(detail::a4_error(res, "Failed to revoke " + what +
                                                          " for one or more linked "
                                                          "identities — try again"),
                                "application/json");
                return;
            }
            erase_principals = std::move(*principals);
        } else {
            // Governance Gate 7 BLOCKING fix (UP-7): FAIL CLOSED here —
            // mirror the SCIM seam's `revoke_linked_credentials_or_fail`
            // (scim_routes.cpp), which 503s + audits
            // "api_token_store_unavailable" rather than skip-and-proceed
            // when its token_store is null/not open. A null ApiTokenStore
            // means credentials CANNOT be revoked, and proceeding to
            // `remove_user` below anyway would silently leave every linked
            // principal's API tokens live — exactly the CC6.8 gap ADR-2001
            // exists to close. server.cpp constructs ApiTokenStore
            // unconditionally whenever pg_pool_ is set and fails the whole
            // boot otherwise, so a live server NEVER reaches this handler
            // with a null store — this branch is test-harness-only
            // (SettingsRoutesHarness/SettingsOwnerDeleteHarness, which
            // predate ADR-2001) and every wired-store outcome is covered by
            // SettingsAdr2001Harness's PG-backed tests.
            spdlog::error("DELETE /api/settings/users: no ApiTokenStore wired — refusing to "
                         "delete '{}' without being able to revoke its credentials (ADR-2001)",
                         username);
            audit_fn_(req, "user.delete", "failure", "User", username,
                     "api_token_store_unavailable");
            res.status = 503;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Credential store unavailable — try )"
                R"(again","level":"error"}})");
            res.set_content(detail::a4_error(res, "Credential store unavailable — try again"),
                            "application/json");
            return;
        }

        switch (auth_mgr_->remove_user_checked(username)) {
        case auth::RemoveUserOutcome::Removed:
            if (!auth_mgr_->save_config()) {
                spdlog::error("Failed to save config after user removal");
            }
            spdlog::info("User '{}' removed", username);
            (void)detail::emit_behavioral_audit(audit_read_fn_, req, res, "user.delete", "success",
                                                "User", username, revoke_detail);
            // Post-commit personal-data erasure (ADR-0071): best-effort, never changes this
            // response - see deprovision_erasure.hpp.
            run_deprovisioned_hook(on_deprovisioned_, erase_principals);
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"User deleted","level":"success"}})");
            no_store_private(res);
            res.set_content(render_users_fragment(session->username), "text/html; charset=utf-8");
            return;
        case auth::RemoveUserOutcome::LastAdministratorRefused:
            // The LATE refusal: the advisory check above passed (or could not answer), the
            // credentials were already revoked (ADR-2001 credentials-first, kept on purpose:
            // reversing the order would leave linked federated credentials live at full role
            // until a retry), and the guard then refused. Never imply "nothing changed".
            spdlog::warn("DELETE /api/settings/users: '{}' is the last protected administrator; "
                         "refused after its credentials were revoked",
                         username);
            // `partial`, not `denied`: the credentials WERE revoked (a change was made) and
            // the account stays active, so the audit result must not read as "nothing happened".
            audit_fn_(req, "user.delete", "partial", "User", username,
                      "last_administrator_blocked credentials_revoked_before_refusal=true "
                      "account_remains_active=true " +
                          revoke_detail);
            respond_last_administrator_refused(
                res, metrics_registry_,
                "Cannot delete: this account is the fleet's last administrator. Its credentials "
                "were revoked before the refusal; the account remains active");
            return;
        case auth::RemoveUserOutcome::StoreFailure:
            // The row may or may not be deactivated (a lost COMMIT ack, or a fail-closed arm):
            // say only that the delete may not have completed; repeating the DELETE re-runs the
            // guarded write and the session wipe.
            audit_fn_(req, "user.delete", "failure", "User", username,
                      "store_failure credentials_revoked_before_failure=true " + revoke_detail);
            respond_lifecycle_store_unavailable(
                res, "User store unavailable; the delete may not have completed. Linked "
                     "credentials were revoked. Try again");
            return;
        case auth::RemoveUserOutcome::RemovedSessionWipeFailed:
            // The account IS deactivated (committed) but the durable session wipe failed, so the
            // session row may survive (a local session is refused at validation): a repeated
            // DELETE finishes the wipe.
            if (!auth_mgr_->save_config()) {
                spdlog::error("Failed to save config after user removal");
            }
            audit_fn_(req, "user.delete", "partial", "User", username,
                      "account_deactivated session_wipe_failed=true " + revoke_detail);
            // The account IS deactivated (committed): erase as on a clean removal.
            run_deprovisioned_hook(on_deprovisioned_, erase_principals);
            respond_lifecycle_store_unavailable(
                res, "User deactivated, but session cleanup failed. Repeat the delete to finish");
            return;
        case auth::RemoveUserOutcome::NotFound:
            break;
        }
        // NotFound: the username is not in the user store (or is already inactive). A no-op
        // DELETE is still a privileged-mutation attempt and must surface in the audit chain.
        audit_fn_(req, "user.delete", "denied", "User", username, "user_not_found");
        res.status = 404;
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"User not found","level":"error"}})");
        res.set_content(detail::a4_error(res, "User not found"), "application/json");
    });

    // -- Settings API: Role change (admin only, C1 fix) -------------------------
    // Dedicated endpoint for changing user roles. Separated from user creation
    // to enforce enhanced audit logging and session invalidation.
    sink.Post(R"(/api/settings/users/(.+)/role)", [this](const httplib::Request& req,
                                                         httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session) {
            res.status = 401;
            return;
        }
        // Same-site gate (audited_write.hpp rule 1), and a JSON-only body: a URL-encoded or
        // text/plain POST is what a cross-site form can send without a preflight.
        if (refuse_cross_site(req, res, *session, "/api/settings/users/{username}/role"))
            return;
        if (!is_json_content_type(req.get_header_value("Content-Type"))) {
            audit_fn_(req, "user.role_change", "denied", "User", req.matches[1].str(),
                      "content_type_not_json");
            res.status = 415;
            res.set_content(detail::a4_error(res, "Content-Type must be application/json"),
                            "application/json");
            return;
        }
        // admin_fn_ admits a JIT-elevated session (effective_role). An elevation is temporary
        // authority, and an account role is a STANDING grant: letting an elevated `user`
        // change an account's role would turn the elevation into a durable administrator that
        // outlives the window (the same principle as rbac_admin_predicate.hpp, decision 1).
        // Require the session's own role (`session->role`, not `effective_role`): a local
        // account's role, or the IdP-mapped role of an SSO session. Sessions are wiped on a
        // role change, which bounds how stale that cached role can be.
        if (session->role != auth::Role::admin) {
            audit_fn_(req, "user.role_change", "denied", "User", req.matches[1].str(),
                      "elevated_session_role_change_blocked");
            res.status = 403;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Changing an account role needs your own administrator role, not an elevation","level":"error"}})");
            res.set_content(detail::a4_error(res, "Changing an account role needs your own "
                                                  "administrator role, not a temporary elevation"),
                            "application/json");
            return;
        }
        // PR2 — MFA step-up gate. Role changes promote/demote a
        // principal's authority; require fresh MFA proof.
        if (step_up_fn_ &&
            !step_up_fn_(req, res, *session, "POST /api/settings/users/{username}/role"))
            return;
        if (session->username.empty()) {
            spdlog::error("POST /api/settings/users/:username/role: session has empty username");
            res.status = 500;
            return;
        }
        auto target_username = req.matches[1].str();

        // H1 FIX: Validate username in path parameter
        if (!is_valid_username(target_username)) {
            // SOC 2 CC7.2: every denied branch on a privileged-mutation
            // endpoint emits an audit event so the SIEM evidence chain is
            // complete (governance PR4 audit-coverage).
            audit_fn_(req, "user.role_change", "denied", "User", target_username,
                      "invalid_username");
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Invalid username format","level":"error"}})");
            res.set_content(detail::a4_error(res, "Invalid username format"), "application/json");
            return;
        }

        // Self-demotion guard — can't change your own role. Shared
        // comparison (rbac_admin_predicate.hpp's is_self_target) — call site
        // #2 of the third-call-site trigger named at the DELETE handler
        // above (#397/#403); A2's unassign-own-Administrator-grant guard is
        // the third, per that guard's own doc comment.
        if (is_self_target(*session, target_username)) {
            spdlog::warn("User '{}' attempted to change their own role via "
                         "/api/settings/users/:username/role — rejected",
                         session->username);
            audit_fn_(req, "user.role_change", "denied", "User", target_username,
                      "self_role_change_blocked");
            res.status = 403;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Cannot change your own role","level":"error"}})");
            res.set_content(detail::a4_error(res, "Cannot change your own role"),
                            "application/json");
            return;
        }

        // Parse requested role from JSON body
        std::string requested_role;
        try {
            auto json = nlohmann::json::parse(req.body);
            if (!json.contains("role") || !json["role"].is_string()) {
                audit_fn_(req, "user.role_change", "denied", "User", target_username,
                          "missing_role");
                res.status = 400;
                res.set_header(
                    "HX-Trigger",
                    R"({"showToast":{"message":"Missing or invalid 'role' field","level":"error"}})");
                res.set_content(detail::a4_error(res, "Missing or invalid 'role' field"),
                                "application/json");
                return;
            }
            requested_role = json["role"].get<std::string>();
        } catch (const std::exception& e) {
            audit_fn_(req, "user.role_change", "denied", "User", target_username, "invalid_json");
            res.status = 400;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Invalid JSON body","level":"error"}})");
            res.set_content(detail::a4_error(res, "Invalid JSON body"), "application/json");
            return;
        }

        // Allowlist check — only 'admin' or 'user' allowed
        auth::Role new_role;
        if (requested_role == "admin") {
            new_role = auth::Role::admin;
        } else if (requested_role == "user") {
            new_role = auth::Role::user;
        } else {
            audit_fn_(req, "user.role_change", "denied", "User", target_username, "invalid_role");
            res.status = 400;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Invalid role: must be 'admin' or 'user'","level":"error"}})");
            res.set_content(detail::a4_error(res, "Invalid role: must be 'admin' or 'user'"),
                            "application/json");
            return;
        }

        // Get current role for audit logging
        auto current_entry_opt = auth_mgr_->get_user_role(target_username);
        if (!current_entry_opt &&
            current_entry_opt.error() == auth::AuthManager::GetUserRoleError::DbError) {
            // #4068: a store error is NOT "user not found" - say so in the audit row and
            // answer a retryable 503 (nothing has been changed yet).
            spdlog::error("POST /api/settings/users/{}/role: AuthDB lookup failed - refusing the "
                          "role change on an unanswered read",
                          ::yuzu::log_key_token(target_username));
            audit_fn_(req, "user.role_change", "failure", "User", target_username,
                      "store_unavailable");
            respond_lifecycle_store_unavailable(
                res, "User store temporarily unavailable. No change was made; try again in a "
                     "few seconds.");
            return;
        }
        if (!current_entry_opt) {
            audit_fn_(req, "user.role_change", "denied", "User", target_username, "user_not_found");
            res.status = 404;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"User not found","level":"error"}})");
            res.set_content(detail::a4_error(res, "User not found"), "application/json");
            return;
        }
        auth::Role old_role = *current_entry_opt;

        // No-op if role unchanged
        if (old_role == new_role) {
            // No state change, but audit the operator's intent — distinguishes
            // "tried to set already-current role" from "no request was made"
            // for compliance review.
            audit_fn_(req, "user.role_change", "no_op", "User", target_username,
                      "same_role=" + auth::role_to_string(new_role));
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Role unchanged","level":"info"}})");
            no_store_private(res);
            res.set_content(render_users_fragment(session->username), "text/html; charset=utf-8");
            return;
        }

        // Audit-first (ADR-0033 section 9, audited_write.hpp rule 2): no `attempted` row, no
        // role change.
        if (!detail::audit_attempted(audit_read_fn_, req, res, "user.role_change", "User",
                                     target_username,
                                     "old_role=" + auth::role_to_string(old_role) +
                                         ",new_role=" + auth::role_to_string(new_role)))
            return;

        // Perform role change (AuthManager::update_role_checked() runs the #4966 guarded write,
        // then handles the cache + session invalidation after the commit). There is no
        // pre-write revoke on this path, so a refusal changed nothing at all.
        switch (auth_mgr_->update_role_checked(target_username, new_role)) {
        case auth::UpdateRoleOutcome::Updated:
            break;
        case auth::UpdateRoleOutcome::LastAdministratorRefused:
            spdlog::warn("POST /api/settings/users/:username/role: '{}' is the last protected "
                         "administrator; demotion refused",
                         target_username);
            audit_fn_(req, "user.role_change", "denied", "User", target_username,
                      "last_administrator_blocked");
            respond_last_administrator_refused(
                res, metrics_registry_,
                "Cannot demote: this account is the fleet's last administrator");
            return;
        case auth::UpdateRoleOutcome::InactivePromotionRefused:
            audit_fn_(req, "user.role_change", "denied", "User", target_username,
                      "inactive_promotion_refused");
            res.status = 409;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Cannot promote an inactive account","level":"error"}})");
            res.set_content(detail::a4_error(res, "Cannot promote an inactive account"),
                            "application/json");
            return;
        case auth::UpdateRoleOutcome::NotFound:
            audit_fn_(req, "user.role_change", "denied", "User", target_username,
                      "user_not_found");
            res.status = 404;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"User not found","level":"error"}})");
            res.set_content(detail::a4_error(res, "User not found"), "application/json");
            return;
        case auth::UpdateRoleOutcome::UpdatedSessionWipeFailed:
            // The role IS changed (committed) but a session at the old role may survive. No
            // retry hint: a repeat answers 200 "Role unchanged" and never redoes the wipe.
            audit_fn_(req, "user.role_change", "partial", "User", target_username,
                      "role_changed session_wipe_failed=true old_role=" +
                          auth::role_to_string(old_role) +
                          " new_role=" + auth::role_to_string(new_role));
            respond_committed_no_retry(
                res,
                "Role updated, but session cleanup failed. Revoke the user's sessions to finish");
            return;
        case auth::UpdateRoleOutcome::StoreFailure:
            spdlog::error("Failed to update role for '{}'", target_username);
            audit_fn_(req, "user.role_change", "failure", "User", target_username,
                      "store_failure");
            // The owner outcome does not distinguish "nothing committed" from "committed but the
            // commit acknowledgement was lost", and the failure path's durable session wipe may
            // itself have failed. A repeat of this POST would then find the role already set and
            // answer 200 "Role unchanged" WITHOUT redoing the wipe, so no retry is promised:
            // the operator checks the role and revokes the sessions.
            respond_committed_no_retry(
                res,
                "Role store unavailable; the change may or may not have been applied. Check the "
                "user's role and revoke the user's sessions");
            return;
        }

        // Enhanced audit logging (C1 requirement)
        std::string old_role_str = auth::role_to_string(old_role);
        std::string new_role_str = auth::role_to_string(new_role);
        spdlog::info("User role changed: {} {} -> {} by {}", target_username, old_role_str,
                     new_role_str, session->username);
        (void)detail::emit_behavioral_audit(audit_read_fn_, req, res, "user.role_change", "success",
                                            "User", target_username,
                                            "old_role=" + old_role_str + ",new_role=" + new_role_str);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Role updated","level":"success"}})");
        no_store_private(res);
        res.set_content(render_users_fragment(session->username), "text/html; charset=utf-8");
    });

    // -- Settings API: Enrollment tokens (admin only, HTMX) --------------------
    sink.Post("/api/settings/enrollment-tokens", [this](const httplib::Request& req,
                                                        httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto label = extract_form_value(req.body, "label");
        auto max_uses_s = extract_form_value(req.body, "max_uses");
        auto ttl_s = extract_form_value(req.body, "ttl_hours");

        int max_uses = auth::kDefaultEnrollmentTokenMaxUses;
        int ttl_hours = auth::kDefaultEnrollmentTokenTtlHours;
        try {
            // Strict: `stoi("0x5")` is 0 and max_uses 0 means UNLIMITED, so a mistyped limit
            // used to mint an unlimited token. A field left BLANK takes the bounded default
            // above; only a literal 0 means "unlimited" / "no expiry"; anything else must be
            // one base-10 integer.
            if (!max_uses_s.empty())
                max_uses = yuzu::server::strict_stoi(max_uses_s);
            if (!ttl_s.empty())
                ttl_hours = yuzu::server::strict_stoi(ttl_s);
            // A negative TTL computes `ttl_hours > 0 ? ... : 0` and 0 means NEVER EXPIRES, so a
            // typed `-1` used to mint a credential with no expiry. Refuse it. (`-0` and `00`
            // parse to a literal 0 and keep the documented meaning.)
            if (ttl_hours < 0)
                throw std::invalid_argument("negative ttl_hours");
        } catch (const std::exception&) {
            audit_fn_(req, "enrollment.token_create", "denied", "EnrollmentToken", "",
                      "invalid_numeric_parameter");
            res.status = 400;
            // The dashboard drops 4xx bodies (swap:false): the toast is what the operator sees.
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Invalid numeric parameter - nothing was created","level":"error"}})");
            res.set_content(detail::a4_error(res, "invalid numeric parameter"),
                            "application/json");
            return;
        }

        auto ttl = ttl_hours > 0 ? std::chrono::seconds(static_cast<std::int64_t>(ttl_hours) * 3600)
                                 : std::chrono::seconds(0);

        auto session = auth_fn_(req, res);
        if (!session)
            return;
        auto created = auth_mgr_->create_enrollment_token(label, max_uses, ttl, session->username);
        if (!created) {
            // Fail closed: nothing was minted. 503 for an outage; 400 for a value
            // the store bounds reject (over-long label, negative max_uses, ...).
            const bool bad_input = !is_store_unavailable(created.error());
            // Audit posture: set-and-proceed (AuditFn is void), like every
            // neighbouring settings mutation. token_id/label/limits only — NEVER
            // the raw token, which does not exist yet on this path.
            audit_fn_(req, "enrollment.token_create", bad_input ? "denied" : "failure",
                      "EnrollmentToken", "",
                      std::string(bad_input ? "invalid_input" : "store_unavailable") +
                          " by=" + session->username);
            res.status = bad_input ? 400 : 503;
            res.set_header("HX-Trigger",
                           bad_input
                               ? R"({"showToast":{"message":"Invalid token parameters","level":"error"}})"
                               : R"({"showToast":{"message":"Enrollment store unavailable - token not created","level":"error"}})");
            no_store_private(res);
            res.set_content(render_tokens_fragment(), "text/html; charset=utf-8");
            return;
        }

        // token_id ONLY in the audit row (8 hex of the hash) — the raw token is
        // shown once in the response and must never reach the audit store.
        audit_fn_(req, "enrollment.token_create", "success", "EnrollmentToken", created->token_id,
                  "by=" + session->username + " max_uses=" + std::to_string(max_uses) +
                      " ttl_s=" + std::to_string(ttl.count()) + " label=" + audit_token(label));
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Enrollment token created","level":"success"}})");
        no_store_private(res); // the raw token is in this body
        res.set_content(render_tokens_fragment(created->raw_token), "text/html; charset=utf-8");
    });

    sink.Delete(R"(/api/settings/enrollment-tokens/(.+))", [this](const httplib::Request& req,
                                                                  httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto token_id = req.matches[1].str();
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        auto revoked = auth_mgr_->revoke_enrollment_token(token_id);
        if (!revoked) {
            const bool bad_input = !is_store_unavailable(revoked.error());
            audit_fn_(req, "enrollment.token_revoke", bad_input ? "denied" : "failure",
                      "EnrollmentToken", token_id, "store_error by=" + session->username);
            res.status = bad_input ? 400 : 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Enrollment store unavailable - token NOT revoked","level":"error"}})");
            no_store_private(res);
            res.set_content(render_tokens_fragment(), "text/html; charset=utf-8");
            return;
        }
        // An unknown token_id is a no-op the operator must be able to see: the audit row says
        // denied, so the toast must not say revoked.
        audit_fn_(req, "enrollment.token_revoke", *revoked ? "success" : "denied",
                  "EnrollmentToken", token_id,
                  std::string(*revoked ? "" : "token_not_found ") + "by=" + session->username);
        res.set_header(
            "HX-Trigger",
            *revoked
                ? R"({"showToast":{"message":"Enrollment token revoked","level":"success"}})"
                : R"j({"showToast":{"message":"Token not found - nothing revoked (it may have been removed)","level":"warning"}})j");
        no_store_private(res);
        res.set_content(render_tokens_fragment(), "text/html; charset=utf-8");
    });

    // -- Batch enrollment token generation (JSON API for scripting) -------------
    sink.Post("/api/settings/enrollment-tokens/batch", [this](const httplib::Request& req,
                                                              httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        // A blank body keeps every default; any other body must be one JSON object (a truncated
        // document used to mint 10 single-use tokens that never expire).
        nlohmann::json batch_body = nlohmann::json::object();
        const bool body_blank =
            std::all_of(req.body.begin(), req.body.end(),
                        [](unsigned char c) { return std::isspace(c) != 0; });
        if (!body_blank) {
            batch_body = nlohmann::json::parse(req.body, nullptr, /*allow_exceptions=*/false);
            if (batch_body.is_discarded() || !batch_body.is_object()) {
                audit_fn_(req, "enrollment.bulk_token_create", "denied", "EnrollmentToken", "",
                          "invalid_body");
                res.status = 400;
                res.set_header("HX-Trigger",
                               R"({"showToast":{"message":"Request body must be a JSON object - nothing was created","level":"error"}})");
                res.set_content(detail::a4_error(res, "request body must be a JSON object"),
                                "application/json");
                return;
            }
        }
        auto label = extract_json_string(batch_body, "label");

        int count = 10;
        // Batch tokens stay single-use by default; only ttl_hours gets the bounded default.
        int max_uses = 1;
        int ttl_hours = auth::kDefaultEnrollmentTokenTtlHours;
        try {
            // Strict (see the single-token route): a malformed limit must never read as 0.
            read_enrollment_int(batch_body, "count", count);
            read_enrollment_int(batch_body, "max_uses", max_uses);
            read_enrollment_int(batch_body, "ttl_hours", ttl_hours);
            // A negative TTL computes `ttl_hours > 0 ? ... : 0` and 0 means NEVER EXPIRES, so a
            // typed `-1` used to mint a credential with no expiry. Refuse it. (`-0` and `00`
            // parse to a literal 0 and keep the documented meaning.)
            if (ttl_hours < 0)
                throw std::invalid_argument("negative ttl_hours");
        } catch (const std::exception&) {
            audit_fn_(req, "enrollment.bulk_token_create", "denied", "EnrollmentToken", "",
                      "invalid_numeric_parameter");
            res.status = 400;
            // The dashboard drops 4xx bodies (swap:false): the toast is what the operator sees.
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Invalid numeric parameter - nothing was created","level":"error"}})");
            res.set_content(detail::a4_error(res, "invalid numeric parameter"),
                            "application/json");
            return;
        }

        if (count < 1 || count > 10000) {
            audit_fn_(req, "enrollment.bulk_token_create", "denied", "EnrollmentToken", "",
                      "count_out_of_range");
            res.status = 400;
            res.set_content(detail::a4_error(res, "count must be 1-10000"), "application/json");
            return;
        }

        auto ttl = ttl_hours > 0 ? std::chrono::seconds(static_cast<std::int64_t>(ttl_hours) * 3600)
                                 : std::chrono::seconds(0);

        auto session = auth_fn_(req, res);
        if (!session)
            return;
        std::vector<std::string> tokens;
        std::vector<std::string> token_ids; // audit set: ids only, never raw tokens
        tokens.reserve(static_cast<std::size_t>(count));
        for (int i = 0; i < count; ++i) {
            const auto tok_label = label.empty() ? std::format("batch-{}", i + 1)
                                                 : std::format("{}-{}", label, i + 1);
            auto created =
                auth_mgr_->create_enrollment_token(tok_label, max_uses, ttl, session->username);
            if (!created) {
                // Fail closed. Tokens minted before the failure are real and valid;
                // return them so the operator can use or revoke them.
                const bool bad_input = !is_store_unavailable(created.error());
                audit_fn_(req, "enrollment.bulk_token_create", bad_input ? "denied" : "failure",
                          "EnrollmentToken", "",
                          std::string(bad_input ? "invalid_input" : "store_unavailable") +
                              " by=" + session->username + " requested=" + std::to_string(count) +
                              " minted_before_failure=" + std::to_string(tokens.size()));
                res.status = bad_input ? 400 : 503;
                // A4 envelope, extended with the tokens that WERE minted before the
                // failure (they are real and valid; the operator can use or revoke).
                auto body = nlohmann::json::parse(
                    detail::a4_error(res, "enrollment token could not be persisted"),
                    nullptr, /*allow_exceptions=*/false);
                if (!body.is_object())
                    body = nlohmann::json::object();
                body["count"] = tokens.size();
                body["tokens"] = tokens;
                no_store_private(res);
                res.set_content(body.dump(), "application/json");
                return;
            }
            token_ids.push_back(created->token_id);
            tokens.push_back(std::move(created->raw_token));
        }

        audit_fn_(req, "enrollment.bulk_token_create", "success", "EnrollmentToken", "",
                  "by=" + session->username + " max_uses=" + std::to_string(max_uses) +
                      " ttl_s=" + std::to_string(ttl.count()) + " label=" + audit_token(label) +
                      " " + bulk_audit_detail(token_ids));

        no_store_private(res); // N raw tokens are in this body
        res.set_content(nlohmann::json({{"count", tokens.size()}, {"tokens", tokens}}).dump(),
                        "application/json");
    });

    // -- Settings API: API tokens (admin only, HTMX) ---------------------------
    sink.Post("/api/settings/api-tokens", [this](const httplib::Request& req,
                                                 httplib::Response& res) {
        if (!perm_fn_(req, res, "ApiToken", "Write"))
            return;
        if (!api_token_store_ || !api_token_store_->is_open()) {
            res.status = 503;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Token store unavailable — please retry","level":"error"}})");
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        // MFA step-up gate, matching POST /api/v1/tokens: issuing a bearer
        // credential needs fresh MFA proof. Before any parsing or mutation.
        if (step_up_fn_ && !step_up_fn_(req, res, *session, "POST /api/settings/api-tokens")) {
            toast_step_up_refusal(res);
            return;
        }

        auto name = extract_form_value(req.body, "name");
        auto ttl_s = extract_form_value(req.body, "ttl_hours");
        auto mcp_tier = extract_form_value(req.body, "mcp_tier");

        if (name.empty()) {
            res.set_content("<span class=\"feedback-error\">Token name is required.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        // UP-H2 (gov Gate 4, unhappy-path): clamp `name` length BEFORE
        // any audit emission. Same DoS-via-oversized-payload class as
        // the REST /api/v1/tokens site — see comment there for the full
        // rationale. The HTMX form input has an HTML `maxlength="64"`
        // attribute but the server cannot trust client-side limits;
        // mirror the same 256-char cap as the REST surface.
        if (name.size() > 256) {
            res.set_content("<span class=\"feedback-error\">invalid_input_length: name "
                            "exceeds 256 chars.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        if (!mcp::is_valid_tier(mcp_tier)) {
            res.set_content("<span class=\"feedback-error\">Invalid MCP tier. Must be readonly, "
                            "operator, or supervised.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        int64_t expires_at = 0;
        if (!ttl_s.empty()) {
            try {
                // Strict: a mistyped TTL ("0x5" -> 0) used to mint a token that never expires.
                int ttl_hours = yuzu::server::strict_stoi(ttl_s);
                if (ttl_hours < 0) // would mint a token that never expires; refused, nothing minted
                    throw std::invalid_argument("negative ttl_hours");
                if (ttl_hours > 0) {
                    auto now = std::chrono::duration_cast<std::chrono::seconds>(
                                   std::chrono::system_clock::now().time_since_epoch())
                                   .count();
                    expires_at = now + static_cast<int64_t>(ttl_hours) * 3600;
                }
            } catch (const std::exception&) {
                res.set_content("<span class=\"feedback-error\">Invalid TTL value.</span>",
                                "text/html; charset=utf-8");
                return;
            }
        }

        // An MCP-tier token needs an expiry of at most 90 days. Refuse here, as POST
        // /api/v1/tokens does, so a plain input error is not reported below as a CSPRNG failure
        // (503, a false yuzu_secure_random_failure_total increment and a false csprng_unavailable
        // audit row).
        if (!mcp_tier.empty()) {
            if (expires_at <= 0) {
                res.set_content("<span class=\"feedback-error\">An MCP-tier token needs a TTL "
                                "(hours, at most 2160).</span>",
                                "text/html; charset=utf-8");
                return;
            }
            const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                                 std::chrono::system_clock::now().time_since_epoch())
                                 .count();
            if (expires_at - now > 90LL * 24 * 3600) {
                res.set_content("<span class=\"feedback-error\">An MCP-tier token TTL cannot "
                                "exceed 90 days.</span>",
                                "text/html; charset=utf-8");
                return;
            }
        }

        // Token issuance hardening: the caller is derived from the authenticated session (a
        // bearer is rechecked under the principal lock), never from a username.
        auto result = api_token_store_->create_token_for(
            IssuanceCaller::from_session_fields(session->auth_source, session->api_token_id), name,
            session->username, expires_at, {}, mcp_tier);
        if (!result && result.error().find("CSPRNG") == std::string::npos) {
            // Not an entropy failure: a store refusal (principal-state gate, bearer recheck) or a
            // retryable store fault. Never reported as a CSPRNG failure (no false
            // yuzu_secure_random_failure_total increment, no false csprng_unavailable audit row).
            const auto cls = detail::classify_engine_store_error(result.error());
            const bool refused = cls == detail::EngineStoreErrorClass::IssuanceRefused;
            const bool retryable = cls == detail::EngineStoreErrorClass::Transient;
            const bool rejected = cls == detail::EngineStoreErrorClass::PermanentStoreFault;
            const bool ineligible = result.error() == kIssuanceBearerIneligibleMsg;
            bool audit_emitted = true;
            if (audit_store_ && (refused || retryable || rejected)) { // 400s are not audited
                try {
                    audit_emitted = audit_store_->log(
                        {.principal = session->username,
                         .principal_role = auth::role_to_string(auth::effective_role(*session)),
                         .action = "api_token.create",
                         .target_type = "ApiToken",
                         .target_id = name,
                         .detail = ineligible ? kAuditDetailBearerNotAdminEligible
                                   : refused  ? "issuance_refused"
                                   : rejected ? "store_rejected"
                                              : "store_unavailable",
                         .source_ip = req.remote_addr,
                         .result = refused ? "denied" : "failure"});
                } catch (...) {
                    spdlog::error("api_token.create (HTMX) audit emission threw");
                    audit_emitted = false;
                }
            }
            // HTTP 200 on purpose: htmx 2 drops 4xx/5xx responses for #api-token-section, so a
            // refusal or transient fault sent as an error status would never reach the operator.
            // The refusal itself is carried by the rendered span, the Retry-After header (a
            // transient fault) and the audit row.
            if (retryable)
                res.set_header("Retry-After", "2");
            if (!audit_emitted)
                res.set_header("Sec-Audit-Failed", "true");
            res.set_content(std::string("<span class=\"feedback-error\">") +
                                (ineligible  ? html_escape(kIssuanceBearerIneligibleMsg)
                                 : refused   ? html_escape(kIssuanceRefusedMsg)
                                 : retryable ? "Token store unavailable, please retry."
                                             : html_escape(result.error())) +
                                "</span>",
                            "text/html; charset=utf-8");
            return;
        }
        if (!result) {
            // sre-1 (gov Gate 6): Prometheus signal for CSPRNG failure
            // on the HTMX surface (parity with the REST surfaces). Uses
            // `site="api_token_htmx"` so SRE rules can distinguish
            // dashboard-driven failures from API-driven failures if
            // needed, while a label-agnostic alert
            //   rate(yuzu_secure_random_failure_total[5m]) > 0
            // still fires for both.
            if (metrics_registry_) {
                metrics_registry_
                    ->counter("yuzu_secure_random_failure_total",
                              {{"reason", "prng_failure"}, {"site", "api_token_htmx"}})
                    .increment();
            }
            // F-002 (gov Gate 2, security-guardian): mirror the REST
            // failure-path audit at the HTMX surface. Same SOC 2 CC7.2/CC7.3
            // requirement applies — a token-issuance attempt rejected for
            // a CSPRNG entropy failure is a security-relevant event and
            // must produce an audit row even though the request never made
            // it to the store-side success path. Detail field carries the
            // `csprng_unavailable:` marker for SIEM correlation. Logged
            // before the response is sent so a mid-response crash still
            // leaves the audit trail (defensive ordering).
            //
            // UP-H1 (gov Gate 4): capture the AuditStore::log bool return
            // and wrap in try/catch so an exception from the SQLite
            // audit pipeline does not abort the dashboard fragment
            // response. On silent persist failure or exception, set
            // `Sec-Audit-Failed: true` header so HTMX-aware operator
            // tooling can detect the partial-success on the dashboard
            // surface (parity with the REST envelopes). The fragment
            // body is also annotated with a hidden marker for tests.
            bool audit_emitted = true;
            if (audit_store_) {
                try {
                    audit_emitted =
                        audit_store_->log({.principal = session->username,
                                           .principal_role = auth::role_to_string(auth::effective_role(*session)),
                                           .action = "api_token.create",
                                           .target_type = "ApiToken",
                                           .target_id = name,
                                           .detail = "csprng_unavailable: " + result.error(),
                                           .source_ip = req.remote_addr,
                                           .result = "failure"});
                } catch (const std::exception& ex) {
                    spdlog::error("api_token.create (HTMX) audit emission threw: {}", ex.what());
                    audit_emitted = false;
                } catch (...) {
                    spdlog::error("api_token.create (HTMX) audit emission threw unknown");
                    audit_emitted = false;
                }
            }
            // sre-2 (gov Gate 6, sre): HTTP 200 on purpose. htmx 2 drops 4xx/5xx responses for
            // #api-token-section (default responseHandling), so a 503 here never reached the
            // operator: the rendered error span is the operator-facing signal. The failure
            // stays machine-visible through Retry-After (a retry hint), the
            // yuzu_secure_random_failure_total counter and the audit row.
            res.set_header("Retry-After", "5");
            if (!audit_emitted)
                res.set_header("Sec-Audit-Failed", "true");
            res.set_content("<span class=\"feedback-error\"" +
                                std::string(audit_emitted ? "" : " data-audit-emitted=\"false\"") +
                                ">CSPRNG unavailable: " + html_escape(result.error()) + "</span>",
                            "text/html; charset=utf-8");
            return;
        }

        spdlog::info("API token '{}' created by {}", name, session->username);

        if (audit_store_) {
            // Success-path audit fire-and-forget — bool intentionally
            // discarded because the response is the success fragment
            // regardless; if the audit row fails to persist, the
            // AuditStore::emit_failed_ counter still increments and
            // the operator-visible metric paths catch it.
            (void)audit_store_->log({.principal = session->username,
                                     .principal_role = auth::role_to_string(auth::effective_role(*session)),
                                     .action = "api_token.create",
                                     .target_type = "ApiToken",
                                     .target_id = name,
                                     .detail = "mcp_tier=" +
                                               (mcp_tier.empty() ? std::string("none") : mcp_tier),
                                     .source_ip = req.remote_addr,
                                     .result = "success"});
        }

        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"API token created","level":"success"}})");
        std::string filter = auth::effective_role(*session) == auth::Role::admin
                                 ? std::string{}
                                 : session->username; // JIT elevation → admin view
        no_store_private(res);
        res.set_content(render_api_tokens_fragment(result.value(), filter),
                        "text/html; charset=utf-8");
    });

    sink.Delete(R"(/api/settings/api-tokens/(.+))", [this](const httplib::Request& req,
                                                           httplib::Response& res) {
        if (!perm_fn_(req, res, "ApiToken", "Delete"))
            return;
        if (!api_token_store_ || !api_token_store_->is_open()) {
            res.status = 503;
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Token store unavailable — please retry","level":"error"}})");
            res.set_content(detail::a4_error(res, "service unavailable"), "application/json");
            return;
        }
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        // MFA step-up gate, matching DELETE /api/v1/tokens/{id}; before the
        // ownership lookup and any mutation.
        if (step_up_fn_ &&
            !step_up_fn_(req, res, *session, "DELETE /api/settings/api-tokens/{id}")) {
            toast_step_up_refusal(res);
            return;
        }
        auto token_id = req.matches[1].str();

        // Owner-scoped revocation (fixes the sibling IDOR to #222 on
        // the HTMX dashboard path). A caller with ApiToken:Delete
        // may only revoke their own tokens; the only bypass is an
        // effective admin (the global admin role, or a session holding
        // a JIT admin elevation). We return a generic "not found"
        // fragment in both the missing-id and the not-owner cases
        // so the dashboard does not become an enumeration oracle.
        auto existing = api_token_store_->get_token(token_id);
        if (!existing.has_value()) {
            // DB error on the ownership pre-check — surface a retryable error,
            // not a misleading "Token not found" that reads as already-gone
            // while the token may still be live (ADR-0012 §1).
            spdlog::error("API token '{}' ownership check failed for {}: {}", token_id,
                          session->username, existing.error());
            res.status = 503;
            res.set_header("Retry-After", "2");
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Token store unavailable — please retry","level":"error"}})");
            res.set_content(
                detail::a4_error(res, "Token store unavailable — please retry", {.retry_after_ms = 2000}),
                "application/json");
            return;
        }
        auto& tok = *existing; // std::optional<ApiToken>
        bool denied = tok && tok->principal_id != session->username &&
                      auth::effective_role(*session) != auth::Role::admin; // honour JIT elevation
        if (!tok || denied) {
            if (denied && audit_store_) {
                // [[nodiscard]] on AuditStore::log is the SOC 2 CC6.6
                // evidence-integrity flag (PR #883 HIGH-2 pattern); the
                // denied audit path already returns 404 so the persist
                // failure is bookkeeping-only here. Cast to void.
                (void)audit_store_->log({.principal = session->username,
                                         .principal_role = auth::role_to_string(auth::effective_role(*session)),
                                         .action = "api_token.revoke",
                                         .target_type = "ApiToken",
                                         .target_id = token_id,
                                         .detail = "owner=" + tok->principal_id,
                                         .source_ip = req.remote_addr,
                                         .result = "denied"});
            }
            // Return a minimal error-only fragment with zero token
            // data. An earlier iteration of this fix rendered the
            // full token table via render_api_tokens_fragment(),
            // which leaked every user's token IDs to a denied
            // probe — see governance Gate 4 unhappy-path UP-11.
            // The pre-existing "success path renders all tokens"
            // bug on `list_tokens()` with no owner filter is a
            // separate follow-up (tracked: render_api_tokens_fragment
            // must be scoped to the caller's principal or the
            // panel must become admin-only).
            res.status = 404;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Token not found","level":"error"}})");
            res.set_content(detail::a4_error(res, "Token not found"), "application/json");
            return;
        }

        auto revoked = api_token_store_->revoke_token(token_id);
        if (!revoked.has_value()) {
            // The revoke did NOT persist (lease timeout / query error). Do NOT
            // toast or audit success — that would tell an operator revoking a
            // stolen laptop's token that it died when it did not (ADR-0030
            // §Posture; the old code discarded this bool and always claimed
            // success). Audit the failure and surface a retryable error.
            spdlog::error("API token '{}' revoke did not persist (requested by {}): {}", token_id,
                          session->username, revoked.error());
            if (audit_store_) {
                (void)audit_store_->log(
                    {.principal = session->username,
                     .principal_role = auth::role_to_string(auth::effective_role(*session)),
                     .action = "api_token.revoke",
                     .target_type = "ApiToken",
                     .target_id = token_id,
                     .detail = "owner=" + tok->principal_id + " db_error=true",
                     .source_ip = req.remote_addr,
                     .result = "failure"});
            }
            res.status = 503;
            res.set_header("Retry-After", "2");
            res.set_header(
                "HX-Trigger",
                R"({"showToast":{"message":"Revoke did not persist — please retry","level":"error"}})");
            res.set_content(
                detail::a4_error(res, "Revoke did not persist — please retry", {.retry_after_ms = 2000}),
                "application/json");
            return;
        }
        if (!*revoked) {
            // DB write succeeded but no row matched — the token was already gone
            // (a concurrent revoke/delete after the ownership check). Mirror the
            // not-found fragment rather than claim a fresh revoke.
            res.status = 404;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Token not found","level":"error"}})");
            res.set_content(detail::a4_error(res, "Token not found"), "application/json");
            return;
        }

        spdlog::info("API token '{}' revoked by {}", token_id, session->username);

        if (audit_store_) {
            (void)audit_store_->log({.principal = session->username,
                                     .principal_role = auth::role_to_string(auth::effective_role(*session)),
                                     .action = "api_token.revoke",
                                     .target_type = "ApiToken",
                                     .target_id = token_id,
                                     .detail = "owner=" + tok->principal_id,
                                     .source_ip = req.remote_addr,
                                     .result = "success"});
        }

        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"API token revoked","level":"success"}})");
        std::string filter = auth::effective_role(*session) == auth::Role::admin
                                 ? std::string{}
                                 : session->username; // JIT elevation → admin view
        no_store_private(res);
        res.set_content(render_api_tokens_fragment({}, filter), "text/html; charset=utf-8");
    });

    // -- Settings API: Pending agents (admin only, HTMX) -----------------------

    // Bulk approve/deny — registered BEFORE the (.+) catch-all patterns
    sink.Post("/api/settings/pending-agents/bulk-approve", [this](const httplib::Request& req,
                                                                  httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        // ONE atomic UPDATE .. WHERE status='pending' RETURNING: a row a concurrent
        // admin denied (or another replica moved) between "list" and "act" is never
        // overwritten, and the count/audit set is exactly what THIS call moved.
        auto moved = auth_mgr_->approve_all_pending_agents(session->username);
        if (!moved) {
            audit_fn_(req, "enrollment.bulk_approve", "failure", "Agent", "",
                      "store_unavailable by=" + session->username);
            res.status = 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Enrollment store unavailable - nothing approved","level":"error"}})");
            no_store_private(res);
            res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
            return;
        }
        const auto count = moved->size();
        audit_fn_(req, "enrollment.bulk_approve", "success", "Agent", "",
                  "by=" + session->username + " " + bulk_audit_detail(*moved));
        spdlog::info("Bulk approved {} pending agent(s) by {}", count, session->username);
        res.set_header("HX-Trigger", R"({"showToast":{"message":")" + std::to_string(count) +
                                         R"( agent(s) approved","level":"success"}})");
        no_store_private(res);
        res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
    });

    sink.Post("/api/settings/pending-agents/bulk-deny", [this](const httplib::Request& req,
                                                               httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        auto moved = auth_mgr_->deny_all_pending_agents(session->username);
        if (!moved) {
            audit_fn_(req, "enrollment.bulk_deny", "failure", "Agent", "",
                      "store_unavailable by=" + session->username);
            res.status = 503;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"Enrollment store unavailable - nothing denied","level":"error"}})");
            no_store_private(res);
            res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
            return;
        }
        const auto count = moved->size();
        audit_fn_(req, "enrollment.bulk_deny", "success", "Agent", "",
                  "by=" + session->username + " " + bulk_audit_detail(*moved));
        spdlog::info("Bulk denied {} pending agent(s) by {}", count, session->username);
        res.set_header("HX-Trigger", R"({"showToast":{"message":")" + std::to_string(count) +
                                         R"( agent(s) denied","level":"warning"}})");
        no_store_private(res);
        res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
    });

    // A pending-agent id that is empty, `.` or `..` can never be addressed by a
    // browser-built URL (dot segments collapse), so an API call carrying one is
    // refused outright rather than matched against the store. An id over 256 bytes or with
    // a byte below 0x20 (the shared audit floor) is refused the same way, and leaves no row:
    // the denial row below would carry it as target_id.
    auto refuse_unaddressable_agent_id = [this](const httplib::Request& req,
                                                httplib::Response& res, const char* verb,
                                                const std::string& agent_id,
                                                const std::string& by) -> bool {
        const bool audit_safe = auth::agent_id_is_audit_safe(agent_id);
        if (audit_safe && path_segment_ok(agent_id))
            return false;
        if (audit_safe)
            audit_fn_(req, verb, "denied", "Agent", agent_id, "invalid_agent_id by=" + by);
        res.status = 400;
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Invalid agent id","level":"error"}})");
        no_store_private(res);
        res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
        return true;
    };

    // Single-row Approve and Deny share one body. The store answers changed / wrong_status /
    // not_found, and each is told to the operator: a stale click must never read as success
    // (the audit row says denied), and an already-decided row is never reversed.
    auto decide_pending = [this, refuse_unaddressable_agent_id](const httplib::Request& req,
                                                                httplib::Response& res,
                                                                bool approve) {
        if (!admin_fn_(req, res))
            return;
        const char* const action = approve ? "enrollment.approve" : "enrollment.deny";
        const std::string past = approve ? "approved" : "denied";
        const auto toast = [&](const std::string& message, const char* level) {
            res.set_header("HX-Trigger", R"({"showToast":{"message":")" + message +
                                             R"(","level":")" + level + R"("}})");
        };
        auto agent_id = req.matches[1].str();
        auto session = auth_fn_(req, res);
        if (!session)
            return;
        if (refuse_unaddressable_agent_id(req, res, action, agent_id, session->username))
            return;
        auto decided = approve ? auth_mgr_->approve_pending_agent(agent_id, session->username)
                               : auth_mgr_->deny_pending_agent(agent_id, session->username);
        if (!decided) {
            const bool bad_input = !is_store_unavailable(decided.error());
            audit_fn_(req, action, bad_input ? "denied" : "failure", "Agent", agent_id,
                      "store_error by=" + session->username);
            res.status = bad_input ? 400 : 503;
            toast(bad_input ? "Invalid agent id"
                            : "Enrollment store unavailable - agent NOT " + past,
                  "error");
            no_store_private(res);
            res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
            return;
        }
        switch (*decided) {
        case auth::PendingTransitionOutcome::changed:
            audit_fn_(req, action, "success", "Agent", agent_id, "by=" + session->username);
            toast("Agent " + past, approve ? "success" : "warning");
            break;
        case auth::PendingTransitionOutcome::wrong_status:
            // Refused: the row was already decided (by this admin in another tab, another
            // admin, or another replica). Acting on it would reverse that decision with no
            // trail; the store left it untouched. 409, like the Forget route.
            audit_fn_(req, action, "denied", "Agent", agent_id,
                      "refused_wrong_status by=" + session->username);
            res.status = 409;
            toast("Cannot " + std::string(approve ? "approve" : "deny") +
                      ": agent has already been approved or denied",
                  "error");
            break;
        case auth::PendingTransitionOutcome::not_found:
            audit_fn_(req, action, "denied", "Agent", agent_id,
                      "agent_not_found by=" + session->username);
            toast("Agent not found - nothing " + past + " (it may have been removed)",
                  "warning");
            break;
        }
        no_store_private(res);
        res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
    };

    sink.Post(R"(/api/settings/pending-agents/(.+)/approve)",
              [decide_pending](const httplib::Request& req, httplib::Response& res) {
                  decide_pending(req, res, /*approve=*/true);
              });

    sink.Post(R"(/api/settings/pending-agents/(.+)/deny)",
              [decide_pending](const httplib::Request& req, httplib::Response& res) {
                  decide_pending(req, res, /*approve=*/false);
              });

    sink.Delete(R"(/api/settings/pending-agents/(.+))",
                [this, refuse_unaddressable_agent_id](const httplib::Request& req, httplib::Response& res) {
                    if (!admin_fn_(req, res))
                        return;
                    auto agent_id = req.matches[1].str();
                    auto session = auth_fn_(req, res);
                    if (!session)
                        return;
                    if (refuse_unaddressable_agent_id(req, res, "enrollment.remove", agent_id,
                                                      session->username))
                        return;
                    auto removed = auth_mgr_->remove_pending_agent(agent_id);
                    if (!removed) {
                        const bool bad_input = !is_store_unavailable(removed.error());
                        audit_fn_(req, "enrollment.remove", bad_input ? "denied" : "failure",
                                  "Agent", agent_id, "store_error by=" + session->username);
                        res.status = bad_input ? 400 : 503;
                        res.set_header(
                            "HX-Trigger",
                            R"({"showToast":{"message":"Enrollment store unavailable - try again","level":"error"}})");
                    } else {
                        switch (*removed) {
                        case auth::RemovePendingOutcome::removed:
                            audit_fn_(req, "enrollment.remove", "success", "Agent", agent_id,
                                      "by=" + session->username);
                            break;
                        case auth::RemovePendingOutcome::wrong_status:
                            // Refused: removing a denied/approved row would silently
                            // reverse an admin decision with no audit trail (governance
                            // Finding 1). 409 — a caller/state conflict, not a store
                            // outage or a plain not-found.
                            audit_fn_(req, "enrollment.remove", "denied", "Agent", agent_id,
                                      "refused_wrong_status by=" + session->username);
                            res.status = 409;
                            res.set_header(
                                "HX-Trigger",
                                R"({"showToast":{"message":"Cannot remove: agent has already been approved or denied","level":"error"}})");
                            break;
                        case auth::RemovePendingOutcome::not_found:
                            audit_fn_(req, "enrollment.remove", "denied", "Agent", agent_id,
                                      "agent_not_found by=" + session->username);
                            break;
                        }
                    }
                    no_store_private(res);
                    res.set_content(render_pending_fragment(), "text/html; charset=utf-8");
                });

    auto sanitise = [](std::string_view in, std::size_t max_len = 128) -> std::string {
        std::string out;
        out.reserve(std::min(in.size(), max_len));
        for (char c : in) {
            if (out.size() >= max_len)
                break;
            unsigned char u = static_cast<unsigned char>(c);
            // Strip C0 controls, DEL, and high-bit bytes — exact policy
            // from fleet_topology_store.cpp::sanitise_for_audit.
            if (u < 0x20 || u == 0x7f || u >= 0x80) {
                out.push_back(' ');
            } else {
                out.push_back(static_cast<char>(u));
            }
        }
        return out;
    };
    // Cookie-session writes require a same-site Origin or Referer; the pre-routing gate
    // (same_site_write_gate.hpp) decides that, after authentication, before this handler runs.
    // This copy is defence in depth and serves the TestRouteSink tests, which bypass
    // pre-routing. It is not a substitute for the central gate.
    auto origin_safe = [this, sanitise](const httplib::Request& req, httplib::Response& res,
                                        const std::string& action_for_audit) -> bool {
        auto host = req.get_header_value("Host");
        auto origin = req.get_header_value("Origin");
        auto referer = req.get_header_value("Referer");

        // Shared same-site comparison (web_utils) — one implementation across
        // settings + ca_routes (#1241 H-1). This site keeps the 403 + csrf.denied
        // audit; ca_routes' dashboard revoke calls the same helper.
        //
        // The operator-declared external-origin allowlist (#2537) comes straight
        // from Config here, because this owner already holds one. CaRoutes and
        // DashboardRoutes take theirs via set_csrf_trusted_origins() rather than
        // acquire a Config dependency they otherwise have no use for. A null
        // cfg_ yields an empty span — same-host only, fail-closed, never open.
        if (origin_is_same_site(host, origin, referer,
                                cfg_ ? std::span<const std::string>(cfg_->csrf_trusted_origins)
                                     : std::span<const std::string>{})) {
            return true;
        }
        res.status = 403;
        res.set_content(detail::a4_error(res, "cross-origin POST refused"), "application/json");
        audit_fn_(req, "csrf.denied", "error", "Endpoint", action_for_audit,
                  "Origin/Referer host mismatch (Origin=" + sanitise(origin) +
                      " Referer=" + sanitise(referer) + " Host=" + sanitise(host) + ")");
        return false;
    };

    // -- Settings API: Auto-approve rules (HTMX) ------------------------------

    // Enrollment policy admits machines to the fleet, so every write here FAILS CLOSED on
    // audit (ADR-0033 section 9: no audit row -> no mutation). Order, per request:
    // authorize -> same-site check -> validate -> `attempt` row (refuse 503 if it is not
    // persisted) -> mutate + persist -> `success` / `error` outcome row. Rejected input is
    // never echoed. The 4xx/5xx body is the A4 envelope; the dashboard reads the toast.
    auto aa_refuse = [](httplib::Response& res, int status, const char* message,
                        const char* toast) {
        res.status = status;
        res.set_header("HX-Trigger",
                       std::string(R"({"showToast":{"message":")") + toast +
                           R"(","level":"error"}})");
        res.set_content(detail::a4_error(res, message), "application/json");
    };
    auto aa_attempt = [this, aa_refuse](const httplib::Request& req, httplib::Response& res,
                                        const char* action, const std::string& target_id,
                                        const std::string& detail_text) -> bool {
        if (detail::emit_behavioral_audit(audit_read_fn_, req, res, action, "attempt",
                                          "AutoApproveRule", target_id, detail_text))
            return true;
        spdlog::warn("{} audit fail-closed (503, no change)", action);
        aa_refuse(res, 503, "audit subsystem unavailable; refusing to change enrollment policy "
                            "without durable evidence",
                  "Audit unavailable - change not applied");
        return false;
    };
    auto aa_persist_failed = [this, aa_refuse](const httplib::Request& req, httplib::Response& res,
                                               const char* action, const std::string& target_id,
                                               const std::string& by) {
        audit_fn_(req, action, "error", "AutoApproveRule", target_id,
                  "persist_failed by=" + by);
        aa_refuse(res, 500, "could not persist the auto-approve policy; nothing was changed",
                  "Could not save - change not applied");
    };
    // Parse the {index} path capture; npos = unparseable (treated as "no such rule").
    auto aa_index = [](const std::string& idx_s) -> size_t {
        // stoul throws on overflow
        return idx_s.size() <= 9 ? static_cast<size_t>(std::stoul(idx_s)) : std::string::npos;
    };
    // The rule identity a view states with a toggle or remove (hx-vals): `type` and `value`, and
    // for a toggle the `enabled` state it saw. The list position alone shifts under a concurrent
    // edit. Every field is optional - a script that sends none keeps the by-index behaviour - and
    // the engine checks the stated ones against the rule now at that index under its own lock.
    // A field that is present but malformed cannot be verified: nullopt, refused like a mismatch.
    auto aa_expectation = [](const httplib::Request& req,
                             bool with_enabled) -> std::optional<auth::RuleExpectation> {
        auth::RuleExpectation expect;
        if (req.has_param("type")) {
            expect.type = auth::parse_auto_approve_rule_type(req.get_param_value("type"));
            if (!expect.type)
                return std::nullopt;
        }
        if (req.has_param("value"))
            expect.value = req.get_param_value("value");
        if (with_enabled && req.has_param("enabled")) {
            const auto v = req.get_param_value("enabled");
            if (v != "0" && v != "1")
                return std::nullopt;
            expect.enabled = (v == "1");
        }
        return expect;
    };
    // True when the caller stated any part of the rule it meant (a view's button always does).
    auto aa_identity_sent = [](const auth::RuleExpectation& e) {
        return e.type.has_value() || e.value.has_value() || e.enabled.has_value();
    };
    // 409: the rule at that position is no longer the one the operator was looking at, or there
    // is no rule at that position any more. Nothing changed; the toast says so and the refreshed
    // list is the fix. `reason` is the audit detail's lead token.
    auto aa_stale = [this](const httplib::Request& req, httplib::Response& res,
                           const char* action, const std::string& idx_s, const std::string& by,
                           const char* reason = "stale_rule_view") {
        audit_fn_(req, action, "denied", "AutoApproveRule", idx_s,
                  std::string(reason) + " by=" + by);
        res.status = 409;
        res.set_header(
            "HX-Trigger",
            R"({"showToast":{"message":"That rule changed since this list was loaded - nothing was changed. Check the list and try again.","level":"warning"}})");
        res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
    };

    sink.Post("/api/settings/auto-approve",
              [this, origin_safe, aa_refuse, aa_attempt,
               aa_persist_failed](const httplib::Request& req, httplib::Response& res) {
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session)
                      return;
                  if (!origin_safe(req, res, "/api/settings/auto-approve"))
                      return;
                  const auto by = audit_token(session->username);
                  auto type_s = extract_form_value(req.body, "type");
                  auto value = extract_form_value(req.body, "value");
                  auto label = extract_form_value(req.body, "label");

                  const auto type = auth::parse_auto_approve_rule_type(type_s);
                  std::string err = type ? auth::validate_auto_approve_rule(*type, value, label)
                                         : "unknown rule type";
                  if (!err.empty()) {
                      audit_fn_(req, "enrollment.auto_approve.rule_add", "denied", "AutoApproveRule",
                                "", "rejected=" + audit_token(err) + " by=" + by);
                      aa_refuse(res, 400, "rule rejected: invalid type, value or label",
                                "Rule rejected: invalid type, value or label");
                      return;
                  }

                  const std::string detail_text = "type=" + audit_token(type_s) +
                                                  " value=" + audit_token(value) +
                                                  " label=" + audit_token(label) + " by=" + by;
                  if (!aa_attempt(req, res, "enrollment.auto_approve.rule_add", "", detail_text))
                      return;
                  if (!auto_approve_->add_rule({*type, value, label, true})) {
                      aa_persist_failed(req, res, "enrollment.auto_approve.rule_add", "", by);
                      return;
                  }
                  audit_fn_(req, "enrollment.auto_approve.rule_add", "success", "AutoApproveRule",
                            "", detail_text);
                  spdlog::info("Auto-approve rule added: {}:{} ({}) by {}", audit_token(type_s),
                               audit_token(value), audit_token(label), by);
                  res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
              });

    sink.Post("/api/settings/auto-approve/mode",
              [this, origin_safe, aa_refuse, aa_attempt,
               aa_persist_failed](const httplib::Request& req, httplib::Response& res) {
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session)
                      return;
                  if (!origin_safe(req, res, "/api/settings/auto-approve/mode"))
                      return;
                  const auto by = audit_token(session->username);
                  auto mode = extract_form_value(req.body, "mode");
                  if (mode != "any" && mode != "all") {
                      audit_fn_(req, "enrollment.auto_approve.mode", "denied", "AutoApproveRule",
                                "", "rejected=unknown_mode by=" + by);
                      aa_refuse(res, 400, "mode must be 'any' or 'all'", "Mode rejected");
                      return;
                  }
                  const std::string detail_text = "mode=" + mode + " by=" + by;
                  if (!aa_attempt(req, res, "enrollment.auto_approve.mode", "", detail_text))
                      return;
                  if (!auto_approve_->set_require_all(mode == "all")) {
                      aa_persist_failed(req, res, "enrollment.auto_approve.mode", "", by);
                      return;
                  }
                  audit_fn_(req, "enrollment.auto_approve.mode", "success", "AutoApproveRule", "",
                            detail_text);
                  spdlog::info("Auto-approve mode changed to {} by {}", mode, by);
                  res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
              });

    sink.Post(R"(/api/settings/auto-approve/(\d+)/toggle)",
              [this, origin_safe, aa_attempt, aa_persist_failed, aa_index, aa_expectation,
               aa_identity_sent, aa_stale](const httplib::Request& req, httplib::Response& res) {
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session)
                      return;
                  if (!origin_safe(req, res, "/api/settings/auto-approve/toggle"))
                      return;
                  const auto by = audit_token(session->username);
                  const auto idx_s = req.matches[1].str();
                  const auto expect = aa_expectation(req, /*with_enabled=*/true);
                  if (!expect) {
                      aa_stale(req, res, "enrollment.auto_approve.rule_toggle", idx_s, by);
                      return;
                  }
                  if (!aa_attempt(req, res, "enrollment.auto_approve.rule_toggle", idx_s,
                                  "by=" + by))
                      return;
                  // The engine toggles and reports the rule it acted on under ONE lock, so the
                  // audit row can never name a different rule than the one that changed, and
                  // a stated rule identity is verified under that same lock.
                  const auto edit = auto_approve_->toggle_rule(aa_index(idx_s), *expect);
                  using Status = auth::RuleEdit::Status;
                  if (edit.status == Status::persist_failed) {
                      aa_persist_failed(req, res, "enrollment.auto_approve.rule_toggle", idx_s, by);
                      return;
                  }
                  if (edit.status == Status::mismatch ||
                      (edit.status == Status::not_found && aa_identity_sent(*expect))) {
                      // A view that named a rule whose position no longer exists is as stale as
                      // one whose position now holds another rule; a caller that named nothing
                      // keeps the by-index no-op below.
                      aa_stale(req, res, "enrollment.auto_approve.rule_toggle", idx_s, by,
                               edit.status == Status::mismatch ? "stale_rule_view"
                                                               : "rule_not_found");
                      return;
                  }
                  if (edit.status == Status::ok) {
                      audit_fn_(req, "enrollment.auto_approve.rule_toggle", "success",
                                "AutoApproveRule", idx_s,
                                "type=" + auth::rule_type_to_string(edit.rule.type) +
                                    " value=" + audit_token(edit.rule.value) +
                                    " enabled=" + (edit.rule.enabled ? "1" : "0") +
                                    " by=" + by);
                  } else {
                      audit_fn_(req, "enrollment.auto_approve.rule_toggle", "denied",
                                "AutoApproveRule", idx_s, "rule_not_found by=" + by);
                  }
                  res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
              });

    sink.Delete(R"(/api/settings/auto-approve/(\d+))",
                [this, origin_safe, aa_attempt, aa_persist_failed, aa_index, aa_expectation,
                 aa_identity_sent, aa_stale](const httplib::Request& req, httplib::Response& res) {
                    if (!admin_fn_(req, res))
                        return;
                    auto session = auth_fn_(req, res);
                    if (!session)
                        return;
                    if (!origin_safe(req, res, "/api/settings/auto-approve/delete"))
                        return;
                    const auto by = audit_token(session->username);
                    const auto idx_s = req.matches[1].str();
                    const auto expect = aa_expectation(req, /*with_enabled=*/false);
                    if (!expect) {
                        aa_stale(req, res, "enrollment.auto_approve.rule_remove", idx_s, by);
                        return;
                    }
                    if (!aa_attempt(req, res, "enrollment.auto_approve.rule_remove", idx_s,
                                    "by=" + by))
                        return;
                    const auto edit = auto_approve_->remove_rule(aa_index(idx_s), *expect);
                    using Status = auth::RuleEdit::Status;
                    if (edit.status == Status::persist_failed) {
                        aa_persist_failed(req, res, "enrollment.auto_approve.rule_remove", idx_s,
                                          by);
                        return;
                    }
                    if (edit.status == Status::mismatch ||
                        (edit.status == Status::not_found && aa_identity_sent(*expect))) {
                        aa_stale(req, res, "enrollment.auto_approve.rule_remove", idx_s, by,
                                 edit.status == Status::mismatch ? "stale_rule_view"
                                                                 : "rule_not_found");
                        return;
                    }
                    if (edit.status == Status::ok) {
                        audit_fn_(req, "enrollment.auto_approve.rule_remove", "success",
                                  "AutoApproveRule", idx_s,
                                  "type=" + auth::rule_type_to_string(edit.rule.type) +
                                      " value=" + audit_token(edit.rule.value) +
                                      " label=" + audit_token(edit.rule.label) + " by=" + by);
                        spdlog::info("Auto-approve rule {} removed by {}", idx_s, by);
                    } else {
                        audit_fn_(req, "enrollment.auto_approve.rule_remove", "denied",
                                  "AutoApproveRule", idx_s, "rule_not_found by=" + by);
                    }
                    res.set_content(render_auto_approve_fragment(), "text/html; charset=utf-8");
                });

    // -- Settings API: Management Groups (HTMX) --------------------------------

    // Create is audit-first (ADR-0033 section 9, "no audit row, no mutation", #7074); the twins
    // are POST /api/v1/management-groups and the MCP create_management_group tool. Every refusal
    // that needs no write to decide (permission, empty name, `validate_new_group`) answers first
    // and burns no row. The `attempted` row can wait on the audit pool, so the session and the
    // permission are decided again after it. Failure rows carry a FIXED token and the group name
    // the `attempted` row carries (`mgmt_group_failure_detail`), never store text, and no store
    // text reaches the page: a store fault answers a fixed message, a validation refusal echoes
    // its own closed text, HTML-escaped. The form swaps the response body into
    // #mgmt-groups-section (htmx drops a 4xx/5xx body), so a refusal that must be seen carries
    // an HX-Trigger toast too.
    sink.Post("/api/settings/management-groups", [this](const httplib::Request& req,
                                                        httplib::Response& res) {
        if (!perm_fn_(req, res, "ManagementGroup", "Write"))
            return;
        auto name = extract_form_value(req.body, "name");
        auto parent_id = extract_form_value(req.body, "parent_id");
        auto mtype = extract_form_value(req.body, "membership_type");
        if (name.empty()) {
            res.set_content("<span class=\"feedback-error\">Name required</span>",
                            "text/html; charset=utf-8");
            return;
        }
        const auto set_toast = [&res](const std::string& message, const char* level) {
            res.set_header("HX-Trigger",
                           nlohmann::json{{"showToast", {{"message", message}, {"level", level}}}}
                               .dump());
        };
        const auto refuse_text = [&res](const std::string& text) {
            res.set_content("<span class=\"feedback-error\">" + html_escape(text) + "</span>",
                            "text/html; charset=utf-8");
        };
        // The name and the parent id are bounded and held to clean text before any store read
        // or `attempted` row (mgmt_group_limits.hpp). Fixed text, never the caller's value.
        if (!mgmt_group_name_ok(name)) {
            refuse_text(std::string(kMgmtGroupNameInvalidText));
            return;
        }
        if (!mgmt_group_id_ok(parent_id)) { // an id like this names no group
            refuse_text("parent group not found");
            return;
        }
        // The same membership set the REST and MCP twins hold (mgmt_group_limits.hpp): an empty
        // form value still means `static`; any other value must be `static` or `dynamic`. Fixed
        // text, no audit row, like the two refusals above. The one deliberate difference: REST and
        // MCP refuse an explicit empty membership_type (400 / -32602), while this form keeps it as
        // `static`, because a form posts the field even when it is left blank.
        if (!mtype.empty() && !mgmt_group_membership_type_ok(mtype)) {
            refuse_text(std::string(kMgmtGroupMembershipTypeText));
            return;
        }
        // A fault of the store itself: fixed text, never the store's own (libpq) message.
        const auto store_fault = [&]() {
            static const std::string kMsg = "Management group store unavailable, try again";
            set_toast(kMsg, "error");
            refuse_text(kMsg);
        };
        // No group store wired: answer the fixed store-unavailable refusal before any use of it
        // and before any audit row (nothing can be created, so nothing is attempted).
        if (!mgmt_group_store_) {
            store_fault();
            return;
        }
        ManagementGroup g;
        g.name = name;
        g.parent_id = parent_id;
        g.membership_type = mtype.empty() ? "static" : mtype;

        // The checks create_group runs before its insert, decided here so a refusal burns no
        // `attempted` row.
        if (auto valid = mgmt_group_store_->validate_new_group(g); !valid) {
            if (mgmt_group_error_is_store_fault(valid.error()))
                store_fault();
            else
                refuse_text(valid.error());
            return;
        }

        const auto session = auth_fn_(req, res); // writes its own 401
        if (!session)
            return; // no caller to name: no audit row is written and nothing is created
        g.created_by = session->username;
        // EVERY row of this route that names the caller (the `attempted` row, the `*_revoked`
        // failure rows and the outcome row) is stamped from the session resolved here, as the MFA
        // disable does: each can be written after the session is gone, when the re-resolving
        // `audit_read_fn_` would stamp an empty principal and break principal-based pairing of
        // the rows. Without a session writer wired (tests) they use `audit_read_fn_`.
        const AuditReadFn bound_audit = [&]() -> AuditReadFn {
            if (!audit_as_session_fn_)
                return audit_read_fn_;
            return [writer = audit_as_session_fn_, who = *session,
                    role = auth::role_to_string(auth::effective_role(*session))](
                       const httplib::Request& r, const std::string& action,
                       const std::string& result, const std::string& target_type,
                       const std::string& target_id, const std::string& detail_text) {
                return writer(r, who, role, action, result, target_type, target_id, detail_text);
            };
        }();

        if (!detail::audit_attempted(bound_audit, req, res, "management_group.create",
                                     "ManagementGroup", "", g.name)) {
            // audit_attempted wrote the 503 A4 envelope + Sec-Audit-Failed; the form would show
            // nothing for it, so add the toast.
            set_toast("Audit log unavailable: the group was not created", "error");
            return;
        }

        // The attempted row can wait on the audit pool: authenticate and authorise again, so a
        // session invalidated or a grant revoked during the wait creates nothing. The username
        // is compared too: the resolver falls through its credential sources (cookie, Bearer,
        // X-Yuzu-Token), so with the original session gone a different principal's credential
        // on the same request would resolve, and the rows (bound to the original session) would
        // misname the actor. A different principal counts as revoked.
        // Both refusal arms set a toast: htmx drops a 4xx body, so the operator would otherwise
        // see nothing.
        const auto fresh_session = auth_fn_(req, res); // writes its own 401 when gone
        if (!fresh_session || fresh_session->username != session->username) {
            (void)detail::emit_behavioral_audit(bound_audit, req, res, "management_group.create",
                                                "failure", "ManagementGroup", "",
                                                mgmt_group_failure_detail("session_revoked",
                                                                          g.name));
            if (res.status < 400) { // auth_fn_ writes its own 401; cover one that did not
                res.status = 401;
                res.set_content(detail::a4_error(res, "authentication required"),
                                "application/json");
            }
            set_toast("Session no longer valid: the group was not created", "error");
            return;
        }
        if (!perm_fn_(req, res, "ManagementGroup", "Write")) { // writes its own 403
            (void)detail::emit_behavioral_audit(bound_audit, req, res, "management_group.create",
                                                "failure", "ManagementGroup", "",
                                                mgmt_group_failure_detail("permission_revoked",
                                                                          g.name));
            set_toast("Permission revoked: the group was not created", "error");
            return;
        }
        g.created_by = fresh_session->username;

        auto result = mgmt_group_store_->create_group(g);
        if (!result) {
            // The attempted row is stored, so it gets an outcome with a FIXED token, never the
            // store text (which can carry database error output).
            const auto token = create_failure_token(result.error());
            const bool fault = token == kMgmtGroupTokenStoreError;
            (void)detail::emit_behavioral_audit(bound_audit, req, res, "management_group.create",
                                                "failure", "ManagementGroup", "",
                                                mgmt_group_failure_detail(token, g.name));
            if (fault) {
                // The cause is logged (sanitised), never shown on the page or audited.
                spdlog::error("management_group.create store fault: {}",
                              ::yuzu::log_key_token(result.error()));
                store_fault();
            } else {
                refuse_text(result.error()); // a name conflict or a validation literal: closed text
            }
            return;
        }
        // The group exists: a lost outcome row keeps the success response, marks it
        // `Sec-Audit-Failed` and says so in a toast (the `attempted` row stands as "started,
        // outcome unknown"). Nothing is rolled back.
        if (!detail::emit_behavioral_audit(bound_audit, req, res, "management_group.create",
                                           "success", "ManagementGroup", *result, g.name))
            set_toast("Group created, but its audit record could not be stored", "warning");
        res.set_content(render_management_groups_fragment(), "text/html; charset=utf-8");
    });

    // Delete is audit-first like create (ADR-0033 section 9, "no audit row, no mutation", #7074);
    // the twin is DELETE /api/v1/management-groups/{id}, and both write the same rows with the
    // same key (`mgmt_group_delete_audit_key`: the counts of what the cascade takes with it, as
    // read just before the delete). Every refusal that needs no write to decide (permission, a
    // group that does not exist, the root group, a store that cannot answer) answers first and
    // writes no row; then the `attempted` row; then the session and the permission are decided
    // again, as create does; then the delete; then the outcome row. A refusal is a 4xx/5xx the
    // form drops the body of, so each carries an HX-Trigger toast with FIXED text: the store's
    // own (libpq) message is logged and never shown on the page or audited.
    sink.Delete(
        R"(/api/settings/management-groups/([a-f0-9]+))",
        [this](const httplib::Request& req, httplib::Response& res) {
            if (!perm_fn_(req, res, "ManagementGroup", "Delete"))
                return;
            const auto set_toast = [&res](const std::string& message, const char* level) {
                res.set_header(
                    "HX-Trigger",
                    nlohmann::json{{"showToast", {{"message", message}, {"level", level}}}}.dump());
            };
            const auto refuse = [&](int status, const std::string& text) {
                res.status = status;
                set_toast(text, "error");
                res.set_content("<span class=\"feedback-error\">" + html_escape(text) + "</span>",
                                "text/html; charset=utf-8");
            };
            const auto store_fault = [&]() {
                refuse(503, "Management group store unavailable, try again");
            };
            if (!mgmt_group_store_) { // nothing can be deleted, so nothing is attempted
                store_fault();
                return;
            }

            const auto id = req.matches[1].str();
            if (id.size() > kMgmtGroupIdMaxBytes) { // names no group; no row
                refuse(404, "group not found");
                return;
            }
            if (id == ManagementGroupStore::kRootGroupId) {
                refuse(403, "cannot delete root group");
                return;
            }
            // A failed read is a store fault, never "absent"; only an authoritative answer that
            // the group does not exist is the 404.
            const auto existing = mgmt_group_store_->get_group_checked(id);
            if (!existing) {
                spdlog::warn("management_group.delete group read failure: {}",
                             ::yuzu::log_key_token(existing.error()));
                store_fault();
                return;
            }
            if (!existing->has_value()) {
                refuse(404, "group not found");
                // #7274: a retried delete after a lost reply finds the group already gone. Reap
                // THIS group's collection settings and history (one group, root guard, absence
                // checked inside the statement; never the general pass). Best effort: the reply,
                // status, headers and audit rows are unchanged, and the owner never throws.
                if (collection_settings_orphan_owner_ != nullptr)
                    (void)collection_settings_orphan_owner_->reap_group(
                        id, CollectionSettingsOrphanOwner::Trigger::kDeleteRetry);
                return;
            }
            const std::string key = mgmt_group_delete_audit_key(*mgmt_group_store_, **existing);

            const auto session = auth_fn_(req, res); // writes its own 401
            if (!session)
                return; // no caller to name: no audit row is written and nothing is deleted
            // EVERY row of this route that names the caller is stamped from the session resolved
            // here, as create does (a row can be written after the session is gone). Without a
            // session writer wired (tests) they use `audit_read_fn_`.
            const AuditReadFn bound_audit = [&]() -> AuditReadFn {
                if (!audit_as_session_fn_)
                    return audit_read_fn_;
                return [writer = audit_as_session_fn_, who = *session,
                        role = auth::role_to_string(auth::effective_role(*session))](
                           const httplib::Request& r, const std::string& action,
                           const std::string& result, const std::string& target_type,
                           const std::string& target_id, const std::string& detail_text) {
                    return writer(r, who, role, action, result, target_type, target_id,
                                  detail_text);
                };
            }();

            if (!detail::audit_attempted(bound_audit, req, res, "management_group.delete",
                                         "ManagementGroup", id, key)) {
                // audit_attempted wrote the 503 A4 envelope + Sec-Audit-Failed; the form would
                // show nothing for it, so add the toast.
                set_toast("Audit log unavailable: the group was not deleted", "error");
                return;
            }

            // The attempted row can wait on the audit pool: authenticate and authorise again, and
            // compare the principal (see create).
            const auto fresh_session = auth_fn_(req, res); // writes its own 401 when gone
            if (!fresh_session || fresh_session->username != session->username) {
                (void)detail::emit_behavioral_audit(
                    bound_audit, req, res, "management_group.delete", "failure", "ManagementGroup",
                    id, mgmt_group_failure_detail("session_revoked", key));
                if (res.status < 400) { // auth_fn_ writes its own 401; cover one that did not
                    res.status = 401;
                    res.set_content(detail::a4_error(res, "authentication required"),
                                    "application/json");
                }
                set_toast("Session no longer valid: the group was not deleted", "error");
                return;
            }
            if (!perm_fn_(req, res, "ManagementGroup", "Delete")) { // writes its own 403
                (void)detail::emit_behavioral_audit(
                    bound_audit, req, res, "management_group.delete", "failure", "ManagementGroup",
                    id, mgmt_group_failure_detail("permission_revoked", key));
                set_toast("Permission revoked: the group was not deleted", "error");
                return;
            }

            // The delete reads the role grants the cascade removes (this group's and every
            // descendant's) INSIDE its own transaction, after locking them; a read that fails
            // rolls the delete back (nothing is deleted, a fault below). The store logs its own
            // faults, once. See mgmt_group_cascade_rows.hpp.
            auto deleted =
                mgmt_group_store_->delete_group_recording_grants(id, kMgmtGroupDeleteGrantRowCap);
            if (deleted && deleted->outcome == ManagementGroupStore::DeleteOutcome::kRolledBack) {
                // The COMMIT was not acknowledged and the database says the transaction aborted:
                // nothing was deleted, definitively.
                (void)detail::emit_behavioral_audit(
                    bound_audit, req, res, "management_group.delete", "failure", "ManagementGroup",
                    id, mgmt_group_failure_detail(kMgmtGroupTokenStoreError, key));
                store_fault();
                return;
            }
            // Anything that is not an acknowledged or confirmed delete is unknown, so an outcome
            // added later falls into the cautious branch, never the success path below.
            if (deleted && deleted->outcome != ManagementGroupStore::DeleteOutcome::kCommitted) {
                // The COMMIT was not acknowledged and nothing settles whether the delete landed
                // (or will): the group may be gone. No success row, no cascade rows (the grants
                // are not confirmed removed), so the grants go to the log, and the answer says to
                // check before any retry.
                (void)detail::emit_behavioral_audit(
                    bound_audit, req, res, "management_group.delete", "failure", "ManagementGroup",
                    id, mgmt_group_failure_detail(kMgmtGroupTokenOutcomeUnknown, key));
                log_unrecorded_cascade(*deleted, id, 0, CascadeLogReason::kOutcomeUnknown);
                refuse(503, "The outcome of the delete is unknown; check the group and its roles "
                            "before trying again, it may have been, or may yet be, deleted");
                // #7274: the group may be gone; the targeted reap deletes nothing unless it is
                // absent (see the 404 arm above). The answer and audit rows are unchanged.
                if (collection_settings_orphan_owner_ != nullptr)
                    (void)collection_settings_orphan_owner_->reap_group(
                        id, CollectionSettingsOrphanOwner::Trigger::kDeleteRetry);
                return;
            } else if (!deleted) {
                // The attempted row is stored, so it gets an outcome with a FIXED token, never
                // the store text (which can carry database error output).
                if (deleted.error() == "group not found") { // removed since the read above
                    (void)detail::emit_behavioral_audit(
                        bound_audit, req, res, "management_group.delete", "failure",
                        "ManagementGroup", id, mgmt_group_failure_detail("group_not_found", key));
                    refuse(404, "group not found");
                    // #7274: the race 404 arm; same single-group reap as the pre-read 404.
                    if (collection_settings_orphan_owner_ != nullptr)
                        (void)collection_settings_orphan_owner_->reap_group(
                            id, CollectionSettingsOrphanOwner::Trigger::kDeleteRetry);
                    return;
                }
                // Anything else did not delete and is a fault, never a 404 (the root answer
                // cannot reach here: it was refused above).
                (void)detail::emit_behavioral_audit(
                    bound_audit, req, res, "management_group.delete", "failure", "ManagementGroup",
                    id, mgmt_group_failure_detail(kMgmtGroupTokenStoreError, key));
                store_fault();
                return;
            }
            // The group is gone: a lost outcome row keeps the success response, marks it
            // `Sec-Audit-Failed` and says so in a toast (the `attempted` row stands as "started,
            // outcome unknown"). Nothing is rolled back. The success row also carries the
            // number of grants removed.
            bool audit_lost = !detail::emit_behavioral_audit(
                bound_audit, req, res, "management_group.delete", "success", "ManagementGroup", id,
                mgmt_group_delete_success_key(key, deleted->total));
            // Then one `management_group.role_cascade_removed` row per grant the cascade removed
            // (the list of who lost access; the delete's own rows carry counts only), as the REST
            // twin writes them; what is left unrecorded goes to the server log.
            if (!emit_cascaded_grant_rows(
                    *deleted, id,
                    [&](const std::string& action, const std::string& outcome,
                        const std::string& target_type, const std::string& target_id,
                        const std::string& row_detail) {
                        return detail::emit_behavioral_audit(bound_audit, req, res, action,
                                                             outcome, target_type, target_id,
                                                             row_detail);
                    }))
                audit_lost = true;
            // #7274: the group is gone and every audit row is written; reap its collection
            // settings and history. Best effort and silent to the caller: the owner never throws
            // and logs and counts its own failure or decline. A restart reaps what a FAILED pass
            // leaves; a pass DECLINED by the would-wipe rule leaves its set for as long as the
            // rule holds (see collection_settings_orphan_owner.hpp).
            if (collection_settings_orphan_owner_ != nullptr)
                (void)collection_settings_orphan_owner_->sweep_after_group_delete();
            if (audit_lost)
                set_toast("Group deleted, but its audit record could not be stored", "warning");
            res.set_content(render_management_groups_fragment(), "text/html; charset=utf-8");
        });

    // -- Settings API: MCP toggle (HTMX POST) ---------------------------------
    // The body is parsed at a key boundary and must carry exactly one `enabled` and one
    // `read_only`, each `true` or `false` (integrations_render.cpp). The earlier first-match
    // read treated an absent field as false, so a partial body switched MCP off or flipped
    // Read-only to Full access. Nothing changes on a refused body.
    sink.Post("/api/settings/mcp", [this](const httplib::Request& req, httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        // Same-site check for a cookie-authorised write: a cookie request without a same-site
        // Origin or Referer is refused here too (the pre-routing gate decides it first, so this
        // copy is defence in depth); token callers are exempt.
        const auto session = auth_fn_(req, res);
        if (!session)
            return;
        if (refuse_cross_site(req, res, *session, "/api/settings/mcp"))
            return;
        const auto form = integrations::parse_mcp_form(req.body);
        if (!form) {
            res.status = 400;
            res.set_content(detail::a4_error(res, form.error()), "application/json");
            return;
        }
        const std::string requested =
            "enabled=" + std::string(form->enabled ? "true" : "false") +
            ", read_only=" + std::string(form->read_only ? "true" : "false");
        // Audit-first (ADR-0033 section 9): no `attempted` row, no change to the MCP switches.
        if (!detail::audit_attempted(audit_read_fn_, req, res, "settings.mcp", "MCP",
                                     "mcp_settings", requested))
            return;
        cfg_->mcp_disable = !form->enabled;
        cfg_->mcp_read_only = form->read_only;
        spdlog::info("MCP settings changed: enabled={}, read_only={}", !cfg_->mcp_disable,
                     cfg_->mcp_read_only);
        audit_fn_(req, "settings.mcp", "success", "MCP", "mcp_settings", requested);
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"MCP settings saved","level":"success"}})");
        res.set_content(render_mcp_fragment(), "text/html; charset=utf-8");
    });

    // -- Settings API: Update package management (admin only) -------------------

    sink.Post("/api/settings/updates/upload", [this](const httplib::Request& req,
                                                     httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        if (!update_registry_) {
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">OTA disabled.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        std::string platform, arch, rollout_s, mandatory_s;
        if (req.has_param("platform"))
            platform = req.get_param_value("platform");
        if (req.has_param("arch"))
            arch = req.get_param_value("arch");
        if (req.has_param("rollout_pct"))
            rollout_s = req.get_param_value("rollout_pct");
        if (req.has_param("mandatory"))
            mandatory_s = req.get_param_value("mandatory");

        if (!SETTINGS_REQ_HAS_FILE(req, "file")) {
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">No file uploaded.</span>",
                            "text/html; charset=utf-8");
            return;
        }
        // Optional detached CMS signature (#416/#3807). Optional because a fleet
        // that has not adopted signing yet must still be able to upload, and
        // because the agent — not this server — decides whether an unsigned
        // package is acceptable. Uploading one here does not make it trusted:
        // the agent checks it against an anchor this server never supplies.
        std::string signature_pem;
        if (SETTINGS_REQ_HAS_FILE(req, "signature")) {
            signature_pem = SETTINGS_REQ_GET_FILE(req, "signature").content;
            if (signature_pem.size() > kMaxSignatureBytes) {
                res.status = 400;
                res.set_content("<span class=\"feedback-error\">Signature file is too large "
                                "(max 64 KB). A detached CMS signature is a few KB — check you "
                                "selected the .sig file and not the binary.</span>",
                                "text/html; charset=utf-8");
                return;
            }
        }

        auto uploaded = SETTINGS_REQ_GET_FILE(req, "file");

        // The platform, arch and filename become row keys and path components:
        // a NUL or other control byte, or a byte sequence that is not valid UTF-8,
        // in any of them is refused before anything is written. The audit row
        // carries a fixed token and an empty target id, never the supplied value.
        if (!rbac_text_is_clean(platform) || !rbac_text_is_clean(arch) ||
            !rbac_text_is_clean(uploaded.filename) || !is_valid_utf8(platform) ||
            !is_valid_utf8(arch) || !is_valid_utf8(uploaded.filename)) {
            audit_fn_(req, "ota.package.uploaded", "denied", "UpdatePackage", "",
                      "invalid_package_field");
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">The platform, architecture and "
                            "filename must be valid text without control characters.</span>",
                            "text/html; charset=utf-8");
            return;
        }
        // Case-INSENSITIVE: the server may store packages on a case-insensitive
        // filesystem (macOS, Windows), where "foo.SIG" and "foo.sig" are the
        // same file, so a case-sensitive guard is bypassable there.
        auto ends_with_sig = [](std::string n) {
            if (n.size() < 4)
                return false;
            n = n.substr(n.size() - 4);
            std::transform(n.begin(), n.end(), n.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return n == ".sig";
        };
        if (ends_with_sig(uploaded.filename)) {
            // Signature sidecars are derived as "<binary>.sig", so a package
            // literally named X.sig would occupy package X's sidecar slot. It
            // fails closed (X's agents then see a signature over the wrong
            // bytes and refuse), but the cause would be invisible.
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">Package filenames may not end in "
                            "'.sig' — that suffix is reserved for signature sidecars.</span>",
                            "text/html; charset=utf-8");
            return;
        }
        if (uploaded.content.empty()) {
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">Empty file.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        // A malformed percentage must NOT fall back to 100 (a full-fleet rollout the operator
        // did not ask for): 400, nothing stored. Shared with the rollout route.
        const auto rollout_parsed = yuzu::server::parse_rollout_pct(rollout_s);
        if (!rollout_parsed) {
            yuzu::server::reject_bad_rollout_pct(res, yuzu::server::RolloutRejectEffect::kStored);
            return;
        }
        const int rollout_pct = *rollout_parsed;

        // Shape-check the signature BEFORE the binary is written. A well-sized
        // file of garbage would otherwise be stored, reported "signed" by the
        // settings column, served by CheckForUpdate, and then refused by every
        // anchored agent in BOTH enforcement modes — including permissive, where
        // the documented contract is that unsigned packages are accepted with a
        // warning. The operator's only signal would be a fleet gauge rising after
        // the fact.
        //
        // Placed here, ahead of the write, so a rejection leaves the PREVIOUS
        // package and its signature completely untouched: the operator retries an
        // upload rather than recovering a half-replaced package.
        if (!signature_pem.empty() && !looks_like_pem_cms(signature_pem)) {
            spdlog::warn("OTA upload for {}/{}: rejected — the signature is not PEM-armoured CMS",
                         platform, arch);
            // 400, not the httplib default. Leaving the status unset answered 200
            // for an upload that wrote nothing, so a scripted uploader recorded
            // success and the fleet silently kept the old package. 400 rather than
            // 500 because the input is malformed — the server is fine.
            res.status = 400;
            res.set_header("HX-Trigger",
                           R"({"showToast":{"message":"That signature file is not a PEM CMS )"
                           R"(signature (expected a -----BEGIN CMS----- block). Nothing was )"
                           R"(changed.","level":"error"}})");
            res.set_content(
                detail::a4_error(res, "That signature file is not a PEM CMS signature "
                                       "(expected a -----BEGIN CMS----- block). Nothing was "
                                       "changed."),
                "application/json");
            return;
        }

        auto orig_name =
            uploaded.filename.empty() ? "yuzu-agent-" + platform + "-" + arch : uploaded.filename;

        // #3863: the name is operator-supplied and every artifact path is built
        // from it — the binary, its .sig sidecar and the .upload staging file —
        // so a traversal or absolute name writes all three outside update_dir_.
        // Rejected BEFORE any path is derived from it.
        if (!is_safe_package_filename(orig_name)) {
            spdlog::warn("OTA upload for {}/{}: rejected unsafe package filename", platform, arch);
            res.status = 400;
            res.set_content("<span class=\"feedback-error\">The package filename must be a plain "
                            "filename \u2014 no directory separators, drive letters, or "
                            "<code>..</code>.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto out_path =
            update_registry_->binary_path(UpdatePackage{platform, arch, "", "", orig_name});
        std::error_code ec;
        std::filesystem::create_directories(out_path.parent_path(), ec);

        // ORDERING RULE: THE STEP THAT WEAKENS THE SIGNATURE GOES LAST.
        //
        // Which step that is depends on the upload, so the order is not fixed:
        //
        //   signed upload   -> sidecar, then binary. Writing the binary first
        //                      leaves new-binary + no-signature if we die in
        //                      between, and on the FIRST signed upload of a
        //                      filename there is no predecessor to fall back on,
        //                      so that window spans the whole signing rollout.
        //
        //   unsigned upload -> binary, then remove the sidecar. Removing first
        //                      leaves OLD-binary + no-signature if the binary
        //                      write then fails, which strips protection from a
        //                      package still being served. (This is the hole the
        //                      first version of this reorder left: it removed
        //                      unconditionally up front.)
        //
        // Both orders leave only fail-closed intermediates: a mismatched pair,
        // which every anchored agent refuses. Never the unprotected pair.
        //
        // The sidecar path derives from the filename alone (UpdateRegistry::
        // signature_path -> binary_path = update_dir_ / filename), so it is known
        // here, before `pkg` exists.
        const auto sidecar_path = signature_sidecar_path(out_path);
        const bool signed_upload = !signature_pem.empty();

        // The files this upload replaces are kept until the registry row is
        // written, and put back if it is not. The lock keeps another upload or a
        // delete of the same filename out of that window; it is declared before the
        // guard so the rollback runs while it is still held.
        const std::lock_guard<std::mutex> package_files_lock(ota_package_files_mutex());
        OtaPredecessorGuard predecessors;

        // Every failure answer below first puts the previous files back, explicitly, so
        // the answer can say whether that held. True: everything is as it was and the
        // "nothing was changed" wording that follows is accurate. False: the restore
        // failed, the response is already the 500 that names the kept file, and the
        // caller returns without writing its own.
        const auto restored_or_answered = [&]() -> bool {
            if (predecessors.rollback())
                return true;
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">" +
                                html_escape(predecessors.restore_failure_text()) + "</span>",
                            "text/html; charset=utf-8");
            return false;
        };

        if (!predecessors.preserve(out_path) || !predecessors.preserve(sidecar_path)) {
            if (!restored_or_answered())
                return;
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Could not prepare the package "
                            "directory. Nothing was changed; retry the upload.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        if (signed_upload && !replace_signature_sidecar(sidecar_path, signature_pem)) {
            // Nothing has been written yet: the previous binary and its signature
            // are both untouched, so this is a clean refusal, not a partial state.
            spdlog::error("OTA upload for {}/{}: the signature sidecar could not be written; "
                          "the previous package is unchanged",
                          platform, arch);
            if (!restored_or_answered())
                return;
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">Could not store the signature. "
                            "Nothing was changed \u2014 retry the upload.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        // STAGE AND RENAME, for the same reason the sidecar does. Writing in place
        // with ios::trunc means an ENOSPC part-way through leaves a TRUNCATED
        // binary on the live path — and one whose mtime is NEWER than the sidecar,
        // so the mtime consistency check sees a well-ordered pair and the column
        // reports "signed" for a package whose signature covers nothing that is
        // there. Staging keeps a partial write off the served path entirely.
        //
        // The staging name carries the request's own suffix: a fixed name lets two
        // concurrent uploads of the same filename interleave into one file, and
        // whichever rename loses publishes bytes that do not match its own row.
        static std::atomic<unsigned long long> upload_seq{0};
        auto bin_tmp = out_path;
        bin_tmp += ".upload." + std::to_string(upload_seq.fetch_add(1)) + ".tmp";

        const auto fail_binary = [&](const char* msg) {
            std::error_code rm_ec;
            std::filesystem::remove(bin_tmp, rm_ec);
            if (!restored_or_answered())
                return;
            res.status = 500;
            res.set_content(std::string("<span class=\"feedback-error\">") + msg + "</span>",
                            "text/html; charset=utf-8");
        };

        {
            std::ofstream f(bin_tmp, std::ios::binary | std::ios::trunc);
            if (!f.is_open()) {
                fail_binary("Cannot write file.");
                return;
            }
            f.write(uploaded.content.data(), static_cast<std::streamsize>(uploaded.content.size()));
            // Same reasoning as the sidecar's own close: testing before
            // destruction misses whatever ~ofstream flushes, and a truncated
            // agent binary that reports success is a fleet-wide apply failure.
            f.close();
            if (!f) {
                fail_binary("Could not write the binary completely.");
                return;
            }
        }
        // Durable before publication, matching the sidecar. Without this a crash
        // just after the rename can expose the live name pointing at unflushed
        // (zero-length) bytes.
        if (!fsync_file(bin_tmp)) {
            fail_binary("Could not flush the uploaded binary to disk.");
            return;
        }
        std::error_code bin_ren_ec;
        std::filesystem::rename(bin_tmp, out_path, bin_ren_ec);
        if (bin_ren_ec) {
            fail_binary("Could not publish the uploaded binary.");
            return;
        }

        // The binary is live. NOW drop the signature, if this upload is unsigned —
        // last, per the ordering rule above, so no failure above this line could
        // have left the served package unprotected.
        if (!signed_upload && !replace_signature_sidecar(sidecar_path, signature_pem)) {
            spdlog::error("OTA upload for {}/{}: the previous signature could not be removed; "
                          "the previous package is being restored",
                          platform, arch);
            if (!restored_or_answered())
                return;
            res.status = 500;
            res.set_content("<span class=\"feedback-error\">The old signature could not be "
                            "removed, so the upload was rolled back. Retry the upload.</span>",
                            "text/html; charset=utf-8");
            return;
        }

        auto sha = auth::AuthManager::sha256_hex(uploaded.content);
        auto version = orig_name;
        for (const auto* ext : {".exe", ".bin", ".tar.gz", ".zip", ".msi"}) {
            if (version.size() > std::strlen(ext) &&
                version.substr(version.size() - std::strlen(ext)) == ext) {
                version = version.substr(0, version.size() - std::strlen(ext));
                break;
            }
        }

        UpdatePackage pkg;
        pkg.platform = platform;
        pkg.arch = arch;
        pkg.version = version;
        pkg.sha256 = sha;
        pkg.filename = orig_name;
        pkg.mandatory = (mandatory_s == "true");
        pkg.rollout_pct = rollout_pct;
        pkg.file_size = static_cast<int64_t>(uploaded.content.size());

        // The files above are already published. If the registry row is not
        // written, `predecessors` puts back whatever they replaced (and removes
        // them where there was nothing), so the update directory and the registry
        // agree again, and the request reports the failure instead of success.
        bool recorded = update_registry_->upsert_package(pkg);
        if (!recorded) {
            // A connection lost after the commit looks like a failed write although the
            // row is there, and the same fault usually makes the read-back fail too. So
            // there are three outcomes. The row read back carries exactly what this
            // request wrote: the upload did happen, the new files stay and the request
            // goes down the success path. The listing was read and the row is absent or
            // different: the write did not happen, the previous files go back. The
            // listing could not be read: it is NOT known, and neither deleting the kept
            // copies nor restoring them is safe, so everything is left in place for the
            // operator and the answer says so.
            const auto listing = update_registry_->list_packages_checked();
            if (!listing) {
                spdlog::error("OTA upload for {}/{}: the registry write reported failure and "
                              "the row could not be read back; the new files and the previous "
                              "files are both left in place",
                              platform, arch);
                audit_fn_(req, "ota.package.uploaded", "failure", "UpdatePackage",
                          platform + "/" + arch + "/" + version, "outcome_unknown");
                predecessors.abandon();
                respond_lifecycle_store_unavailable(
                    res, "The registry did not confirm whether the package was recorded. The "
                         "new files were kept, and the previous files are kept as copies "
                         "named *.yuzu_prev_*. Check the package list, then retry the same "
                         "upload: it is safe to repeat.");
                return;
            }
            if (row_carries_upload(*listing, pkg)) {
                spdlog::warn("OTA upload for {}/{}: the registry write reported failure but "
                             "the row carries this upload; treating it as written",
                             platform, arch);
                recorded = true;
            }
        }
        if (!recorded) {
            spdlog::error("OTA upload for {}/{}: the registry row could not be written; the "
                          "previous files are being restored",
                          platform, arch);
            audit_fn_(req, "ota.package.uploaded", "failure", "UpdatePackage",
                      platform + "/" + arch + "/" + version, "store_error");
            if (!restored_or_answered())
                return;
            respond_lifecycle_store_unavailable(
                res, "The package could not be recorded. Nothing was changed; retry the "
                     "upload.");
            return;
        }
        predecessors.commit();
        spdlog::info("OTA package uploaded: {}/{} v{} ({}B, rollout={}%)", platform, arch, version,
                     pkg.file_size, rollout_pct);

        if (!signature_pem.empty())
            spdlog::info("OTA package {}: detached signature stored ({} bytes)", pkg.filename,
                         signature_pem.size());

        // AUDIT. This changes what code the fleet will execute, so it belongs in
        // the evidence store, not only in the server log. `signed=` is the field
        // that matters: an upload with the Signature field left empty silently
        // downgrades the package from signed to unsigned for every endpoint, and
        // without this row that transition has no actor, no timestamp and no
        // outcome. The sibling plugin_signing.bundle.* handler in this same file
        // has recorded exactly this for its own trust artifact all along.
        audit_fn_(req, "ota.package.uploaded", "success", "UpdatePackage",
                  platform + "/" + arch + "/" + version,
                  "file=" + orig_name + " sha256=" + sha +
                      " signed=" + (signature_pem.empty() ? "false" : "true") +
                      " rollout=" + std::to_string(rollout_pct) + "%");

        res.set_content(render_updates_fragment(), "text/html; charset=utf-8");
    });

    sink.Delete(R"(/api/settings/updates/([^/]+)/([^/]+)/([^/]+))",
                [this](const httplib::Request& req, httplib::Response& res) {
                    if (!admin_fn_(req, res))
                        return;
                    if (!update_registry_) {
                        res.status = 400;
                        return;
                    }

                    auto platform = req.matches[1].str();
                    auto arch = req.matches[2].str();
                    auto version = req.matches[3].str();

                    // A NUL or other control byte in a key is refused up front;
                    // the audit row carries a fixed token and an empty target id.
                    if (!rbac_text_is_clean(platform) || !rbac_text_is_clean(arch) ||
                        !rbac_text_is_clean(version) || !is_valid_utf8(platform) ||
                        !is_valid_utf8(arch) || !is_valid_utf8(version)) {
                        audit_fn_(req, "ota.package.deleted", "denied", "UpdatePackage", "",
                                  "invalid_package_field");
                        res.status = 400;
                        res.set_content("<span class=\"feedback-error\">The platform, "
                                        "architecture and version must be valid text without "
                                        "control characters.</span>",
                                        "text/html; charset=utf-8");
                        return;
                    }

                    const std::lock_guard<std::mutex> package_files_lock(
                        ota_package_files_mutex());

                    // The package is looked up with a CHECKED read: a listing that
                    // failed is not "no such package", and going on would remove the
                    // row while leaving its files behind and audit a miss.
                    auto listing = update_registry_->list_packages_checked();
                    if (!listing) {
                        spdlog::error("OTA package delete for {}/{} v{}: the package list could "
                                      "not be read; nothing was removed",
                                      platform, arch, version);
                        audit_fn_(req, "ota.package.deleted", "failure", "UpdatePackage",
                                  platform + "/" + arch + "/" + version, "store_error");
                        respond_lifecycle_store_unavailable(
                            res, "The package could not be looked up. Nothing was changed; "
                                 "retry the delete.");
                        return;
                    }

                    // The registry row goes FIRST, and the files are unlinked only
                    // once that succeeded: a failed row delete leaves the package
                    // exactly as it was (row, binary and sidecar all present).
                    const auto matched_pkg = [&]() -> std::optional<UpdatePackage> {
                        for (auto& pkg : *listing) {
                            if (pkg.platform == platform && pkg.arch == arch &&
                                pkg.version == version)
                                return std::move(pkg);
                        }
                        return std::nullopt;
                    }();

                    if (!update_registry_->remove_package(platform, arch, version)) {
                        spdlog::error("OTA package delete for {}/{} v{}: the registry row could "
                                      "not be removed; the package files were left in place",
                                      platform, arch, version);
                        audit_fn_(req, "ota.package.deleted", "failure", "UpdatePackage",
                                  platform + "/" + arch + "/" + version, "store_error");
                        respond_lifecycle_store_unavailable(
                            res, "The package could not be removed. Nothing was changed; "
                                 "retry the delete.");
                        return;
                    }

                    PackageDeleteOutcome outcome;
                    // Each remove gets its OWN error_code. Sharing one lets the
                    // second call's result overwrite the first, so a failed
                    // binary delete followed by a clean sidecar delete reads as
                    // wholly successful.
                    std::error_code bin_ec;
                    std::error_code sig_ec;
                    if (matched_pkg) {
                        const auto& pkg = *matched_pkg;
                        outcome.matched = true;
                        auto bin_path = update_registry_->binary_path(pkg);
                        outcome.binary_removed = std::filesystem::remove(bin_path, bin_ec);
                        // Remove the signature sidecar with it. Leaving it
                        // behind would let a later upload of a same-named
                        // package inherit a signature made over DIFFERENT
                        // bytes — which the agent would then reject as
                        // tampered, with no obvious cause.
                        outcome.signature_removed = std::filesystem::remove(
                            update_registry_->signature_path(pkg), sig_ec);
                        if (bin_ec) {
                            outcome.binary_error = bin_ec.message();
                        }
                        if (sig_ec) {
                            outcome.signature_error = sig_ec.message();
                        }
                    }

                    spdlog::info("OTA package deleted: {}/{} v{}", platform, arch, version);
                    // Audited for the same reason as the upload: this removes a
                    // binary AND its signature from the fleet's update surface.
                    // Report what actually happened. A delete naming a package that
                    // is not there removes nothing, and recording that as a
                    // successful removal puts a fictional event in the evidence
                    // store — and hides probing of the endpoint from a SIEM rule.
                    //
                    // The result/detail derivation is a pure function in
                    // ota_signature_sidecar.hpp — including why a failed unlink is
                    // never audited as a removal, and why the rejection token is
                    // `denied` rather than a bespoke `not_found`. It lives there
                    // because the failed-unlink branch cannot be reached from a
                    // unit test of this route.
                    const auto audit = describe_package_delete(outcome);
                    audit_fn_(req, "ota.package.deleted", audit.result, "UpdatePackage",
                              platform + "/" + arch + "/" + version, audit.detail);
                    res.set_content(render_updates_fragment(), "text/html; charset=utf-8");
                });

    sink.Post(R"(/api/settings/updates/([^/]+)/([^/]+)/([^/]+)/rollout)",
              [this](const httplib::Request& req, httplib::Response& res) {
                  if (!admin_fn_(req, res))
                      return;
                  if (!update_registry_) {
                      res.status = 400;
                      return;
                  }

                  auto platform = req.matches[1].str();
                  auto arch = req.matches[2].str();
                  auto version = req.matches[3].str();
                  auto pct_s = extract_form_value(req.body, "rollout_pct");

                  // Malformed, EMPTY or above 100 => 400, never the 100% default or a clamp to
                  // it: on an EXISTING package either would silently make it a full-fleet
                  // rollout. (The upload route keeps its lenient default; it creates the row.)
                  const auto pct_parsed = yuzu::server::parse_rollout_pct_strict(pct_s);
                  if (!pct_parsed) {
                      yuzu::server::reject_bad_rollout_pct(
                          res, yuzu::server::RolloutRejectEffect::kChanged);
                      return;
                  }
                  const int pct = *pct_parsed;

                  // Capture the PRIOR percentage before the write. It is the whole
                  // evidentiary value of this row: #3692's scenario is an admin —
                  // or a compromised admin session — silently de-prioritising a
                  // mandatory security patch, and "rollout is 0%" does not
                  // distinguish that from a package that was never rolled out.
                  // "from=100% to=0%" does. `mandatory` is carried for the same
                  // reason: it is what makes the de-prioritisation consequential.
                  // A CHECKED read, NOT list_packages: the ordinary reads on
                  // this store fail SOFT, returning an empty vector on a closed
                  // store, a pool-acquire timeout or a query error. That carve-out
                  // (ADR-0061) was granted because no downstream branch treated an
                  // empty list as a signal — and an audit branch does. Deriving
                  // "not_found" from a soft-failed read would let a PG blip during
                  // a legitimate admin rollout both manufacture key-enumeration
                  // alerts (audit-log.md names `denied` as that filter) and assert,
                  // in the evidence record, that a package which exists did not.
                  // ONE store call, not a find-then-upsert pair. Read and write
                  // are the same row-locked transaction, so the `from=` this row
                  // reports is provably the value the commit replaced. As two
                  // autocommit statements a concurrent write to the same key
                  // could land between them — and it does not take two admins:
                  // one session firing two near-simultaneous requests is enough,
                  // which is exactly the compromised-admin case #3692 exists to
                  // catch. Same shape as `AuditStore::stamp_complete` (ADR-0040,
                  // #2697); see update_registry.hpp.
                  auto change =
                      update_registry_->update_rollout_checked(platform, arch, version, pct);
                  // NOT `status == kFound`: the row can be found inside the
                  // transaction and the write still fail to commit, which is a
                  // distinct outcome the audit row reports differently.
                  const bool committed = change.committed;
                  if (committed)
                      spdlog::info("OTA rollout updated: {}/{} v{} {}% -> {}%", platform, arch,
                                   version, change.prior_rollout_pct, pct);
                  else if (change.status == UpdateRegistry::PackageLookup::kFound)
                      spdlog::error("OTA rollout NOT applied for {}/{} v{}: the package exists "
                                    "at {}% but the registry write did not commit",
                                    platform, arch, version, change.prior_rollout_pct);
                  else if (change.status == UpdateRegistry::PackageLookup::kUnavailable)
                      spdlog::error("OTA rollout for {}/{} v{}: the registry could not be read; "
                                    "the package's existence is UNKNOWN, not absent",
                                    platform, arch, version);

                  // Audited AFTER the write, and reporting what actually happened.
                  // A rollout change alters which endpoints receive a given binary,
                  // so it belongs in the same evidence chain as the upload and the
                  // delete; `spdlog::info` is the application log, not the audit
                  // log, and nothing else in the request path emits an audit row.
                  //
                  // A request naming a package that does not exist changes nothing,
                  // so it must not record a fictional success. The token is
                  // `denied` with the reason in `detail`, NOT a bespoke
                  // `not_found` result: this file's own rejection branches use
                  // that shape (`user.delete` -> "denied" / "invalid_username"),
                  // and audit-log.md's probe-detection recipe tells operators to
                  // filter on `result == "denied"` to surface enumeration — a
                  // fourth token would be invisible to exactly the rule this row
                  // exists to feed.
                  // THE RESULT IS DERIVED FROM THE COMMIT, NOT FROM THE LOOKUP.
                  // `upsert_package` degrades silently on a closed store, a
                  // pool-acquire timeout or a query error, so deriving `success`
                  // from "we found the package" would let this row assert a
                  // "from=100% to=0%" transition that never reached the database —
                  // evidence disagreeing with state, in the one record an incident
                  // responder is meant to be able to trust. `failure` is the
                  // documented token for a failure the handler audits itself.
                  // THREE DISTINCT OUTCOMES, and the store-degraded one is NOT
                  // absence. `denied` is reserved for a package the store actually
                  // reported as absent, because audit-log.md tells operators to
                  // filter on it to surface enumeration; a degraded read reports
                  // `failure`, which is the documented token for a failure the
                  // handler audits itself. Neither the degraded nor the
                  // uncommitted branch may claim a `from=`/`to=` transition — the
                  // detail records what was ATTEMPTED, which asserts nothing false.
                  const char* result = "failure";
                  std::string detail;
                  switch (change.status) {
                  case UpdateRegistry::PackageLookup::kFound:
                      result = committed ? "success" : "failure";
                      // `from=` is now provably the value this write replaced —
                      // it was read under a row lock in the same transaction, so
                      // no concurrent writer can have changed it in between.
                      detail = (committed ? "from=" : "attempted_from=") +
                               std::to_string(change.prior_rollout_pct) +
                               (committed ? "% to=" : "% attempted_to=") + std::to_string(pct) +
                               "% mandatory=" + (change.prior_mandatory ? "true" : "false") +
                               (committed ? "" : " outcome=write_not_committed");
                      break;
                  case UpdateRegistry::PackageLookup::kAbsent:
                      result = "denied";
                      detail = "not_found";
                      break;
                  case UpdateRegistry::PackageLookup::kUnavailable:
                      result = "failure";
                      detail = "attempted_to=" + std::to_string(pct) +
                               "% outcome=store_unavailable existence_unknown=true";
                      break;
                  }
                  audit_fn_(req, "ota.package.rollout_changed", result, "UpdatePackage",
                            platform + "/" + arch + "/" + version, detail);

                  res.set_content(render_updates_fragment(), "text/html; charset=utf-8");
              });

    // ── MFA / TOTP self-service (`/auth-and-authz` P0 #1, SOC 2 CC6.6) ──────
    //
    // Admin-only for PR1 — non-admin operator UX is a follow-up. Each
    // mutation re-renders the panel via the same `#mfa-section` target so
    // the new state (or one-time reveal) lands without a full page reload.
    //
    // Audit verbs use `target_type="User"` (PascalCase per
    // observability-conventions.md spec) and `result ∈ {ok, error}`
    // (spec vocabulary), distinct from the historical lowercase
    // `target_type="user"` + `success/failure` used elsewhere in
    // auth_routes — Gate 4 consistency B1+B2 picks the spec lane.
    //
    // `Cache-Control: no-store, private` and `Vary: Cookie` are set on every
    // MFA response that renders data: the one-time secrets (init's otpauth URI / base32 secret,
    // verify's recovery codes, recovery-codes regenerate) and the MFA state of
    // the account (the fragment and its re-renders), so the browser/proxy/CDN
    // cannot retain the material past the response lifetime (Gate 4
    // unhappy-path UP-9, #6940).
    auto set_no_store = [](httplib::Response& res) {
        res.set_header("Cache-Control", "no-store, private");
        res.set_header("Vary", "Cookie");
        res.set_header("Pragma", "no-cache");
        res.set_header("Referrer-Policy", "no-referrer");
    };

    // Origin/Referer CSRF gate — Hermes Agent red-team finding MEDIUM #2
    // (2026-05-29). Every Settings MFA POST mutates per-user MFA state
    // using session-cookie auth alone.
    //
    // Corrected on #2641 review: an earlier version of this comment said
    // `SameSite=Lax` "is not strict enough to stop a cross-site form POST".
    // That is wrong. Lax sends the cookie on a cross-site top-level
    // navigation only for SAFE methods; POST is not safe, so a purely
    // cross-site form POST arrives with no cookie at all. (Chrome's
    // Lax+POST intervention applies only to cookies with NO SameSite
    // attribute — `auth_routes.cpp` sets it explicitly.) What the gate
    // closes is a SAME-SITE sibling origin: subdomain takeover, XSS on a
    // neighbour, a shared-domain deployment. Those carry the cookie and
    // are a different origin, which is what Origin/Referer catches.
    //
    // We require Origin (or Referer as fallback) to carry the
    // same host as the request's Host header. Cookie-session writes require a
    // same-site Origin or Referer; the pre-routing gate (same_site_write_gate.hpp)
    // decides that first, and this copy is defence in depth.
    // Mismatched host → 403, audited as csrf.denied for SIEM correlation.
    //
    // Hardenings from the re-review round of the Hermes fixes:
    //  - audit detail is sanitised (Gate 2 MEDIUM) — operator-controlled
    //    header bytes go through a control-char-stripping helper capped
    //    at 128 bytes per field so they cannot poison the audit row;
    //  - default ports are normalised (Gate 2 LOW) so a reverse proxy
    //    that strips `:443` / `:80` from `Host` does not false-deny
    //    legitimate same-origin POSTs;
    //  - userinfo / fragment / query chars are rejected (Gate 2 LOW) —
    //    RFC 6454 forbids userinfo in `Origin` and httplib does not
    //    validate URL shape, so anything containing `@`, `?`, or `#`
    //    is treated as a fail-closed mismatch.
    //
    // Scoping note: cookie-session writes require a same-site Origin or
    // Referer, enforced centrally in the pre-routing stage after
    // authentication (same_site_write_gate.hpp). origin_safe is wired into
    // the routes that carry a per-route copy, as defence in depth; its
    // audit rows (result=error, sanitised header bytes) are written only
    // for a request the central gate admitted, or by a TestRouteSink test
    // that bypasses pre-routing.

    sink.Get("/fragments/settings/mfa", [this, set_no_store](const httplib::Request& req,
                                                            httplib::Response& res) {
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session || session->username.empty()) {
            res.status = 401;
            return;
        }
        set_no_store(res);
        res.set_content(render_mfa_fragment(*session), "text/html; charset=utf-8");
    });

    sink.Post("/api/settings/mfa/init", [this, set_no_store, origin_safe](
                                            const httplib::Request& req, httplib::Response& res) {
        if (!origin_safe(req, res, "/api/settings/mfa/init"))
            return;
        if (!admin_fn_(req, res))
            return;
        auto session = auth_fn_(req, res);
        if (!session || session->username.empty()) {
            res.status = 401;
            return;
        }
        auto* db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
        if (!db) {
            audit_fn_(req, "mfa.enroll.initiated", "error", "User", session->username,
                      "auth_db unavailable");
            set_no_store(res);
            res.set_content(
                render_mfa_fragment(*session, {}, {}, {}, {}, "MFA backend unavailable"),
                "text/html; charset=utf-8");
            return;
        }
        // #5342 Gate 8 (F4): no proven hash here — the store anchors the mint
        // to the hash it reads in this same call, so a password change/reset
        // that commits while the mint waits on its row lock refuses it.
        auto init = db->mfa_init_enrollment(session->username, "Yuzu",
                                            /*expected_password_hash_hex=*/std::nullopt);
        if (!init && init.error() == AuthDBError::CredentialChanged) {
            // The credential change is revoking this session; nothing was
            // revealed or written. ONE detail token across every
            // credential_changed refusal site (login init, login confirm,
            // Settings init/verify).
            audit_fn_(req, "mfa.enroll.failed", "error", "User", session->username,
                      "credential_changed");
            set_no_store(res);
            res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                kMfaCredentialChangedMsg),
                            "text/html; charset=utf-8");
            return;
        }
        if (!init) {
            const char* msg = "Enrollment failed";
            bool csprng_detail = false; // #6995: audit detail only; the operator msg is unchanged
            if (init.error() == AuthDBError::MfaAlreadyEnrolled) {
                msg = "MFA is already enabled — disable it first to re-enroll";
            } else if (is_store_unavailable(init.error())) {
                // ★ SECURITY (architect BLOCK follow-through): distinguish a
                // store/decrypt failure from a generic enrollment error —
                // never mislead the operator into retrying a fundamentally
                // broken step; no MFA state changes either way.
                msg = "Authentication store is temporarily unavailable — retry shortly";
                if (is_entropy_failure(init.error())) {
                    // #6995: a CSPRNG fault, not a store outage — own counter, same 503-class msg.
                    mfa_entropy::count(metrics_registry_, mfa_entropy::kSiteEnroll);
                    csprng_detail = true;
                } else if (metrics_registry_) {
                    metrics_registry_
                        ->counter("yuzu_auth_secret_unavailable_total", {{"route", "mfa_enroll"}})
                        .increment();
                }
            }
            audit_fn_(req, "mfa.enroll.initiated", "error", "User", session->username,
                      csprng_detail
                          ? std::string{"csprng_unavailable: mfa_enroll (mfa_init_enrollment, "
                                        "fail-closed)"}
                          : std::string{msg});
            set_no_store(res);
            res.set_content(render_mfa_fragment(*session, {}, {}, {}, {}, msg),
                            "text/html; charset=utf-8");
            return;
        }
        audit_fn_(req, "mfa.enroll.initiated", "ok", "User", session->username, "");
        set_no_store(res);
        res.set_content(render_mfa_fragment(*session, init->otpauth_uri,
                                            init->secret_base32, {}, session->username),
                        "text/html; charset=utf-8");
    });

    sink.Post("/api/settings/mfa/verify",
              [this, set_no_store, origin_safe](const httplib::Request& req,
                                                httplib::Response& res) {
                  if (!origin_safe(req, res, "/api/settings/mfa/verify"))
                      return;
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session || session->username.empty()) {
                      res.status = 401;
                      return;
                  }
                  auto code = extract_form_value(req.body, "code");
                  auto* db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
                  if (!db) {
                      set_no_store(res);
                      res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                          "MFA backend unavailable"),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  // #6079: the confirming code commits the factor, so the caller's session must be
                  // a durable, valid row BEFORE it does; otherwise the enrolment could commit on
                  // a session that ended, was wiped or never had a row, leaving the account
                  // enrolled with no usable proof on that session. Only when a session store is
                  // wired: the store-less (legacy and config-file-user) wiring has no durable
                  // row to require, and its behaviour is unchanged. The read is the raw
                  // `read_durable_mfa_proof` (row existence and ownership only; the rebind
                  // guard concerns a stored generation, which is not judged here). It runs
                  // BEFORE and OUTSIDE the `auth.users` row lock that `mfa_verify_enrollment`
                  // takes: AuthDB must never read the session store. Residual, stated plainly:
                  // a session that ends between this read and the commit still ends in the
                  // best-effort stamp's `not_stamped` outcome below, and the enrolment stands.
                  // The provisional secret is untouched on either refusal, so the same code
                  // can be confirmed from a valid session. An API-token (bearer) caller has no
                  // session cookie and so no durable row: it is refused here by design, and
                  // told so (no cookie at all) rather than that a session ended.
                  if (auth_mgr_->has_session_store()) {
                      using Source = auth::DurableMfaProof::Source;
                      const std::string session_cookie = AuthRoutes::extract_session_cookie(req);
                      const auto durable =
                          auth_mgr_->read_durable_mfa_proof(session_cookie, session->username);
                      if (durable.source != Source::kRow) {
                          const bool unavailable = durable.source == Source::kUnavailable;
                          const std::string msg =
                              unavailable
                                  ? "Session store is temporarily unavailable. Nothing was "
                                    "enrolled; retry shortly."
                              : session_cookie.empty()
                                  ? "This action needs a signed-in browser session. Nothing was "
                                    "enrolled."
                                  : "Your session is no longer valid. Nothing was enrolled; "
                                    "sign in again.";
                          // The session-bound writer (as the disable route's rows): the row is
                          // attributed to the session this handler already resolved, not
                          // re-resolved from the cookie, which is the very thing that may be
                          // missing or stale here. Unwired (tests), `audit_fn_` is the fallback.
                          const std::string refusal_detail = unavailable
                                                                 ? "session_store_unavailable"
                                                                 : "session_not_durable";
                          if (audit_as_session_fn_)
                              (void)audit_as_session_fn_(
                                  req, *session,
                                  auth::role_to_string(auth::effective_role(*session)),
                                  "mfa.enroll.failed", "error", "User", session->username,
                                  refusal_detail);
                          else
                              audit_fn_(req, "mfa.enroll.failed", "error", "User",
                                        session->username, refusal_detail);
                          res.status = unavailable ? 503 : 401;
                          if (unavailable)
                              res.set_header("Retry-After", "5");
                          // htmx swaps no 4xx/5xx body, so the toast is what tells the operator.
                          const nlohmann::json toast = {
                              {"showToast", {{"message", msg}, {"level", "error"}}}};
                          res.set_header("HX-Trigger", toast.dump());
                          set_no_store(res);
                          // A transient outage keeps the provisional form so the same code can be
                          // confirmed on retry; a dead session shows the not-enrolled panel.
                          res.set_content(render_mfa_fragment(*session, {}, {}, {},
                                                              unavailable ? session->username
                                                                          : std::string{},
                                                              msg),
                                          "text/html; charset=utf-8");
                          return;
                      }
                  }
                  auto codes_res = db->mfa_verify_enrollment(session->username, code,
                                                             /*expected_password_hash_hex=*/std::nullopt);
                  if (!codes_res && codes_res.error() == AuthDBError::CredentialChanged) {
                      // #5342 Gate 8 (F4): the password changed while this
                      // enrolment was being confirmed — nothing
                      // was enrolled and no recovery codes were issued. No
                      // retry form (the provisional secret was discarded with
                      // the credential change); the session is being revoked.
                      audit_fn_(req, "mfa.enroll.failed", "error", "User", session->username,
                                "credential_changed");
                      set_no_store(res);
                      res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                          kMfaCredentialChangedMsg),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  if (!codes_res && codes_res.error() == AuthDBError::MfaEnrollmentCancelled) {
                      // #3808: the provisional secret this code was verified against is
                      // no longer the stored one — cleared or replaced by a disable, a
                      // re-init, the stale-provisional sweep, `--mfa-reset` or a KEK
                      // rewrap; the database cannot tell which, so nothing here names a
                      // cause. Nothing was enrolled. Audited as its own benign outcome
                      // (not mfa.enroll.failed; not a store outage — the value is outside
                      // is_store_unavailable(), so no degrade counter).
                      // Render the NOT-ENROLLED state (empty fifth argument): a non-empty
                      // `enrollment_pending_for_verify` would force the provisional code
                      // form, whose secret is gone — the operator would be told to start
                      // again but offered only a confirm box that can never succeed.
                      audit_fn_(req, "mfa.enroll.cancelled", "ok", "User", session->username,
                                "reason=provisional_secret_changed; nothing enrolled");
                      set_no_store(res);
                      res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                          "Enrollment was cancelled or replaced. "
                                                          "Start enrollment again."),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  if (!codes_res) {
                      // Re-render the verify form (no QR re-reveal — the
                      // provisional row survives so the operator's
                      // authenticator app still works at the next 30s
                      // step). Setting `enrollment_pending_for_verify`
                      // routes the renderer to the retry shape; leaving
                      // `new_otpauth_uri` empty suppresses the
                      // one-time secret reveal (Gate 4 happy-path B3).
                      //
                      // ★ SECURITY (architect BLOCK follow-through): a
                      // store/decrypt failure is NOT "code rejected" — never
                      // conflate the two (no enrollment completes / no
                      // recovery codes are issued either way, but the
                      // operator-facing message and audit detail must be
                      // honest about which happened).
                      // The account is already enrolled — a concurrent verify won
                      // the race (or it was already enrolled). It is NOT a rejected
                      // code and NOT a store outage — audit it distinctly so it
                      // does not inflate bad-code-attempt counts (#3777, CC7.2),
                      // and tell the operator the true state rather than "code
                      // rejected". `MfaAlreadyEnrolled` is not in
                      // is_store_unavailable(), so no false 503/degrade path.
                      if (codes_res.error() == AuthDBError::MfaAlreadyEnrolled) {
                          audit_fn_(req, "mfa.enroll.race", "ok", "User", session->username,
                                    "already enrolled by a concurrent verify; no duplicate "
                                    "enrollment");
                          set_no_store(res);
                          res.set_content(
                              render_mfa_fragment(*session, {}, {}, {}, session->username,
                                                  "MFA is already enrolled on this account."),
                              "text/html; charset=utf-8");
                          return;
                      }
                      const bool store_unavailable = is_store_unavailable(codes_res.error());
                      // #6995: a recovery-code CSPRNG fault rolled the enrolment back. Still the
                      // same 503-class operator message, but counted in
                      // yuzu_secure_random_failure_total, not as a store outage.
                      const bool entropy_unavailable = is_entropy_failure(codes_res.error());
                      if (entropy_unavailable) {
                          mfa_entropy::count(metrics_registry_, mfa_entropy::kSiteRecovery);
                      } else if (store_unavailable && metrics_registry_) {
                          metrics_registry_
                              ->counter("yuzu_auth_secret_unavailable_total",
                                       {{"route", "mfa_enroll"}})
                              .increment();
                      }
                      audit_fn_(req, "mfa.enroll.failed", "error", "User", session->username,
                                entropy_unavailable
                                    ? "csprng_unavailable: mfa_recovery (mfa_verify_enrollment, "
                                      "fail-closed, enrollment rolled back)"
                                : store_unavailable ? "secret/store unavailable (fail-closed)"
                                                    : "code rejected");
                      const char* msg =
                          store_unavailable
                              ? "Authentication store is temporarily unavailable — retry shortly."
                              : "Code rejected. Try the next code shown by your authenticator "
                                "(codes refresh every 30 seconds).";
                      set_no_store(res);
                      res.set_content(render_mfa_fragment(*session, {}, {}, {},
                                                          session->username, msg),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  // Enrolment has just committed, and the code that committed it IS a fresh proof
                  // of the factor: stamp the CURRENT cookie session's step-up proof (the same
                  // `stamp_session_mfa_proof` as POST /login/mfa/stepup, so the DB-clock
                  // authoring and every replica's cache refresh are that primitive's), so the
                  // operator can regenerate recovery codes or disable MFA from this very session
                  // without a separate step-up. Only a local cookie session is stamped, and only
                  // when the cookie resolves to the SAME user the form was verified for: a bearer
                  // credential, an OIDC/SAML session or a mismatched cookie never earns it. A
                  // failed stamp does not undo the enrolment (the codes below are shown once), and
                  // neither does a throw from the stamp: the stamp block is wrapped, so the stamp
                  // can never drop the codes reveal or the audit rows below. Those two audit_fn_
                  // calls and the render follow it unguarded, exactly like every other handler in
                  // this file (a throw there is not caught here). The Settings
                  // panel cannot prompt for a step-up, so an operator who is not stamped signs in
                  // again to earn a proof. Never reached on a failed or rejected verification (all
                  // return above).
                  // The audit row below says only `not_stamped`; this line says why. Sampled (1 in
                  // kStampThrewLogEvery, the first always) so a failing auth store cannot become a
                  // log storm. `what()` is text an exception chose, so it is sanitised. Guarded: a
                  // formatter or logger throw must not escape the catch and drop the codes reveal.
                  const auto note_stamp_threw = [](const char* what) noexcept {
                      try {
                          static std::atomic<uint64_t> stamp_threw_hits{0};
                          if (stamp_threw_hits.fetch_add(1, std::memory_order_relaxed) %
                                  kStampThrewLogEvery != 0)
                              return;
                          if (what)
                              spdlog::warn("enrol-confirm: step-up proof stamp threw; recording "
                                           "not_stamped ({})",
                                           onbehalf::sanitize_for_log(what));
                          else
                              spdlog::warn("enrol-confirm: step-up proof stamp threw; recording "
                                           "not_stamped");
                      } catch (...) { // NOLINT(bugprone-empty-catch)
                      }
                  };
                  // #6079: the stamp carries the enrolment's own proof, the generation its UPDATE
                  // produced and the database instant its loading statement captured before the
                  // TOTP check (so it precedes `mfa_enrolled_at`), never the stamp's now(). The
                  // stamp refuses a future-dated instant and, after it commits, clears itself if
                  // the factor generation changed since (`factor_changed`); the enrolment and the
                  // codes below stand either way.
                  bool proof_stamped = false;
                  const char* not_stamped_why = "";
                  try {
                      if (auth_mgr_ && session->auth_source == "local") {
                          const auto cookie_token = AuthRoutes::extract_session_cookie(req);
                          if (!cookie_token.empty()) {
                              const auto cookie_session = auth_mgr_->validate_session(cookie_token, auth::SessionTouch::kSlide);
                              // One credential per request (#7815): a cookie that is not the
                              // credential this request was pinned to is left unstamped.
                              if (cookie_session && cookie_session->auth_source == "local" &&
                                  cookie_session->username == session->username &&
                                  request_pin::admits(*cookie_session)) {
                                  if (stamp_fault_hook_) // test seam, empty in production
                                      stamp_fault_hook_();
                                  using Outcome = auth::AuthManager::MfaStampOutcome;
                                  const auto outcome = auth_mgr_->stamp_session_mfa_proof(
                                      cookie_token,
                                      LocalMfaProof{codes_res->factor_gen, codes_res->verified_ms});
                                  proof_stamped = outcome == Outcome::kStamped;
                                  if (outcome == Outcome::kFactorChanged)
                                      not_stamped_why = ";factor_changed";
                                  else if (outcome == Outcome::kFutureDated)
                                      not_stamped_why = ";verification_future_dated";
                              }
                          }
                      }
                  } catch (const std::exception& ex) {
                      proof_stamped = false;
                      not_stamped_why = "";
                      note_stamp_threw(ex.what());
                  } catch (...) {
                      proof_stamped = false;
                      not_stamped_why = "";
                      note_stamp_threw(nullptr);
                  }
                  audit_fn_(req, "mfa.enroll.verified", "ok", "User", session->username,
                            proof_stamped
                                ? std::string("step_up_proof=stamped")
                                : std::string("step_up_proof=not_stamped") + not_stamped_why);
                  audit_fn_(req, "mfa.recovery_codes.generated", "ok", "User",
                            session->username, "10 codes issued");
                  set_no_store(res);
                  res.set_content(render_mfa_fragment(*session, {}, {}, codes_res->recovery_codes),
                                  "text/html; charset=utf-8");
              });

    sink.Post("/api/settings/mfa/recovery-codes",
              [this, set_no_store, origin_safe](const httplib::Request& req,
                                                httplib::Response& res) {
                  if (!origin_safe(req, res, "/api/settings/mfa/recovery-codes"))
                      return;
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session || session->username.empty()) {
                      res.status = 401;
                      return;
                  }
                  // MFA step-up gate. Minting a fresh recovery-code set hands the caller a
                  // credential that satisfies the step-up challenge itself, and disabling MFA
                  // removes the factor the gate checks; both need a fresh proof first. Before any
                  // mutation. The gate also hands back the factor generation it admitted the
                  // request at; the regeneration compares it under the users row lock (#6079).
                  if (!factor_credential_gate_fn_) {
                      refuse_factor_credential_gate_unwired(
                          req, res, *session, "POST /api/settings/mfa/recovery-codes");
                      return;
                  }
                  const auto admission = factor_credential_gate_fn_(
                      req, res, *session, "POST /api/settings/mfa/recovery-codes");
                  if (!admission) {
                      toast_step_up_refusal(res);
                      return;
                  }
                  if (!admission->local) {
                      refuse_factor_credential_not_local(req, res, *session,
                                                         "POST /api/settings/mfa/recovery-codes");
                      return;
                  }
                  auto* db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
                  if (!db) {
                      set_no_store(res);
                      res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                          "MFA backend unavailable"),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  if (factor_credential_barrier_)
                      factor_credential_barrier_("recovery_codes");
                  auto codes =
                      db->mfa_regenerate_recovery_codes(session->username, admission->factor_gen);
                  if (!codes && codes.error() == AuthDBError::FactorChanged) {
                      // The factor was replaced after the gate admitted this request: nothing was
                      // regenerated, so the new factor's codes are untouched.
                      audit_fn_(req, "mfa.recovery_codes.generated", "denied", "User",
                                session->username,
                                std::format("reason=factor_changed expected_gen={}",
                                            admission->factor_gen));
                      // #6940: every MFA fragment response is no-store; set here, not in the shared
                      // helper (the disable handler already sets it once, and set_header appends).
                      set_no_store(res);
                      respond_mfa_factor_changed(res, *session, "recovery_codes");
                      return;
                  }
                  if (!codes) {
                      // #6995: a refused regeneration is counted like its siblings. A CSPRNG
                      // fault goes to yuzu_secure_random_failure_total; any other store fault to
                      // yuzu_auth_secret_unavailable_total{route="mfa_recovery"}. A business
                      // outcome (e.g. UserNotFound) stays audit-only: not an alertable fault.
                      const bool entropy_unavailable = is_entropy_failure(codes.error());
                      if (entropy_unavailable) {
                          mfa_entropy::count(metrics_registry_, mfa_entropy::kSiteRecovery);
                      } else if (is_store_fault(codes.error()) && metrics_registry_) {
                          metrics_registry_
                              ->counter("yuzu_auth_secret_unavailable_total",
                                        {{"route", "mfa_recovery"}})
                              .increment();
                      }
                      audit_fn_(req, "mfa.recovery_codes.generated", "error", "User",
                                session->username,
                                entropy_unavailable
                                    ? "csprng_unavailable: mfa_recovery "
                                      "(mfa_regenerate_recovery_codes, fail-closed, existing codes "
                                      "unchanged)"
                                    : "regeneration failed");
                      set_no_store(res);
                      res.set_content(
                          render_mfa_fragment(*session, {}, {}, {}, {},
                                              "Could not regenerate codes. Your existing "
                                              "recovery codes should be unchanged; if you "
                                              "are unsure, regenerate again."),
                          "text/html; charset=utf-8");
                      return;
                  }
                  audit_fn_(req, "mfa.recovery_codes.generated", "ok", "User",
                            session->username, "10 codes issued (rotation)");
                  set_no_store(res);
                  res.set_content(render_mfa_fragment(*session, {}, {}, *codes),
                                  "text/html; charset=utf-8");
              });

    sink.Post("/api/settings/mfa/disable",
              [this, set_no_store, origin_safe](const httplib::Request& req,
                                                httplib::Response& res) {
                  if (!origin_safe(req, res, "/api/settings/mfa/disable"))
                      return;
                  if (!admin_fn_(req, res))
                      return;
                  auto session = auth_fn_(req, res);
                  if (!session || session->username.empty()) {
                      res.status = 401;
                      return;
                  }
                  // ONE call for every response path below (a repeat would append a second
                  // Cache-Control header): the state-of-MFA fragments and the sign-out reply.
                  set_no_store(res);
                  // MFA step-up gate (see recovery-codes above): stripping the factor the gate
                  // checks needs a fresh proof. Before the enforcement guard and any mutation.
                  // The gate also hands back the factor generation it admitted the request at; the
                  // clear compares it under the users row lock (#6079).
                  if (!factor_credential_gate_fn_) {
                      refuse_factor_credential_gate_unwired(req, res, *session,
                                                            "POST /api/settings/mfa/disable");
                      return;
                  }
                  const auto admission = factor_credential_gate_fn_(
                      req, res, *session, "POST /api/settings/mfa/disable");
                  if (!admission) {
                      toast_step_up_refusal(res);
                      return;
                  }
                  if (!admission->local) {
                      refuse_factor_credential_not_local(req, res, *session,
                                                         "POST /api/settings/mfa/disable");
                      return;
                  }
                  auto* db = auth_mgr_ ? auth_mgr_->auth_db_ptr() : nullptr;
                  if (!db) {
                      res.set_content(render_mfa_fragment(*session, {}, {}, {}, {},
                                                          "MFA backend unavailable"),
                                      "text/html; charset=utf-8");
                      return;
                  }
                  // Self-target guard (PR3 / docs-mfa invariant #7). Under an
                  // active enforcement mode an operator may not strip MFA
                  // from their own account: it would force re-enrollment at
                  // their next login and leave the current privileged
                  // session unable to clear the step-up gate. `required`
                  // protects every role; `admin-only` protects admins. The
                  // block is audited and surfaced inline (matching the
                  // handler's other error paths — fragment + message, no
                  // status override, so the HTMX swap still renders).
                  const std::string mfa_mode = cfg_ ? cfg_->mfa_enforcement : "optional";
                  const bool enforcement_protects_self =
                      mfa_enforcement_protects(mfa_mode, session->role);
                  if (enforcement_protects_self) {
                      audit_fn_(req, "mfa.disabled", "error", "User", session->username,
                                "blocked: mfa_enforcement=" + mfa_mode);
                      res.set_content(
                          render_mfa_fragment(
                              *session, {}, {}, {}, {},
                              "MFA is required by policy (enforcement=" + mfa_mode +
                                  ") and cannot be disabled for your account."),
                          "text/html; charset=utf-8");
                      return;
                  }
                  // Two rows per disable: an INTENT row ("attempted") written BEFORE the factor is
                  // touched, and an OUTCOME row after (written by `MfaDisableOwner` inside the
                  // clear's own transaction on success, by this handler for denied/error). The
                  // outcome row is written AFTER the actor's own session is deleted, so both are
                  // attributed to the session already resolved, not re-resolved from the cookie.
                  // Order them by the audit `id`.
                  // Returns whether the row persisted; the unwired fallback (tests, other callers)
                  // is a void writer and reports true, so only the production binding can refuse.
                  // This writer serves the intent, denied and error rows only: the success row is
                  // written by the owner inside the clear's transaction, through the
                  // AuditEventForSessionFn seam below.
                  const auto audit = [&](const char* result, const std::string& detail) -> bool {
                      if (audit_as_session_fn_)
                          return audit_as_session_fn_(
                              req, *session, auth::role_to_string(auth::effective_role(*session)),
                              "mfa.disabled", result, "User", session->username, detail);
                      audit_fn_(req, "mfa.disabled", result, "User", session->username, detail);
                      return true;
                  };
                  // The audit-unavailable answer, shared by the intent row below and the owner's
                  // outcome row: 503 + `Sec-Audit-Failed`, MFA untouched.
                  const auto refuse_audit_unavailable = [&] {
                      res.status = 503;
                      res.set_header("Retry-After", "5");
                      res.set_header("Sec-Audit-Failed", "true");
                      // /settings swaps no 5xx body (only /settings/security swaps this
                      // fragment), so the toast is what tells the operator on the main page.
                      res.set_header("HX-Trigger",
                                     R"({"showToast":{"message":"Audit store unavailable; MFA )"
                                     R"(was not changed.","level":"error"}})");
                      res.set_content(
                          render_mfa_fragment(*session, {}, {}, {}, {},
                                              "Audit store unavailable; MFA was not changed."),
                          "text/html; charset=utf-8");
                  };
                  // Fail closed on the intent row: an MFA clear that cannot be recorded does not
                  // happen. Nothing has been cleared and no session has been ended.
                  if (!audit("attempted", "MFA clear requested via Settings")) {
                      spdlog::error("mfa.disabled: the audit store did not accept the intent row "
                                    "for '{}'; MFA was NOT changed",
                                    log_safe(session->username));
                      refuse_audit_unavailable();
                      return;
                  }
                  // Same exit as logout: drop the cookie and send the browser to the landing page.
                  const auto sign_out = [&] {
                      res.set_header("Set-Cookie",
                                     "yuzu_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
                      res.set_header("HX-Redirect", "/home");
                      res.set_content("", "text/plain");
                  };
                  // #6079 PR 2c: the factor clear, the end of EVERY durable session of the account
                  // (the caller's included: any of them may hold an MFA proof made under the factor
                  // just cleared, so the user signs in again) and the OUTCOME audit row commit or
                  // abort TOGETHER in `MfaDisableOwner`'s one transaction. The `attempted` row above
                  // stays the caller's: it is written first and stops the clear if it cannot be
                  // stored. There is no `partial` outcome any more (a clear whose sessions could
                  // not be ended rolls back whole), and a lost outcome row now fails the clear
                  // closed instead of being logged after the fact.
                  if (!audit_event_for_session_fn_) {
                      // The outcome row cannot be built, so the clear cannot run.
                      spdlog::error("mfa.disabled: no outcome-row builder wired for '{}'; MFA was "
                                    "NOT changed",
                                    log_safe(session->username));
                      refuse_audit_unavailable();
                      return;
                  }
                  yuzu::server::MfaDisableRequest clear;
                  clear.username = session->username;
                  clear.expected_factor_gen = admission->factor_gen;
                  // action, result and identity are the caller's; the owner completes only the
                  // detail (empty template: `sessions_ended=<n>`, the text the success row has
                  // always carried).
                  clear.audit_template = audit_event_for_session_fn_(
                      req, *session, auth::role_to_string(auth::effective_role(*session)),
                      "mfa.disabled", "ok", "User", session->username);
                  // Cancelling an enrolment that never completed clears no usable factor, so no
                  // proof can predate one: nothing to end, and the row says so.
                  clear.end_sessions_if_not_enrolled = false;
                  clear.detail_if_not_enrolled = "no verified factor to clear";
                  if (factor_credential_barrier_)
                      factor_credential_barrier_("disable");
                  const auto outcome = auth_mgr_->commit_mfa_disable(clear);
                  switch (outcome.result) {
                  case yuzu::server::MfaDisableResult::kOk:
                      // The outcome row is already committed with the clear.
                      if (!outcome.was_enrolled) {
                          res.set_content(render_mfa_fragment(*session),
                                          "text/html; charset=utf-8");
                          return;
                      }
                      sign_out();
                      return;
                  case yuzu::server::MfaDisableResult::kFactorChanged:
                      // The factor changed after the gate admitted this request (an enrolled
                      // account rotated, or an un-enrolled one finished enrolling): nothing was
                      // cleared and no session ends. The session may be legitimate after a
                      // re-prove. The transaction wrote nothing, so the row is the caller's.
                      audit("denied", std::format("reason=factor_changed expected_gen={}",
                                                  admission->factor_gen));
                      respond_mfa_factor_changed(res, *session, "disable");
                      return;
                  case yuzu::server::MfaDisableResult::kAuditUnavailable:
                      // The outcome row could not be written, so the whole clear rolled back.
                      spdlog::error("mfa.disabled: the audit store did not accept the outcome row "
                                    "for '{}'; MFA was NOT changed",
                                    log_safe(session->username));
                      refuse_audit_unavailable();
                      return;
                  case yuzu::server::MfaDisableResult::kNotFound:
                  case yuzu::server::MfaDisableResult::kStoreUnavailable:
                      break;
                  }
                  // No active row (the account went away mid-request) or a store fault: the
                  // transaction normally rolled back, so the factor and the sessions are
                  // unchanged, but a connection lost exactly at COMMIT may have committed all of
                  // it, so the answer says the factor may not have changed and to check its state
                  // (and AuthManager::commit_mfa_disable has already dropped this replica's cached
                  // sessions of the account for that case). The `error` row is the caller's: the
                  // transaction wrote none.
                  if (!audit("error", "disable failed")) {
                      spdlog::error("mfa.disabled: MFA was not changed for '{}' and the error "
                                    "audit row failed to persist",
                                    log_safe(session->username));
                  }
                  res.status = 503;
                  res.set_header("Retry-After", "5");
                  // /settings swaps no 5xx body, so the toast tells the operator on the main page.
                  res.set_header("HX-Trigger",
                                 R"({"showToast":{"message":"Could not confirm MFA was )"
                                 R"(disabled; it may not have been changed. Check its )"
                                 R"(state.","level":"error"}})");
                  res.set_content(
                      render_mfa_fragment(*session, {}, {}, {}, {},
                                          "Could not disable MFA. It may not have been changed; "
                                          "check its state and try again. If you were signed out, "
                                          "sign in and check its state."),
                      "text/html; charset=utf-8");
              });
}

} // namespace yuzu::server
