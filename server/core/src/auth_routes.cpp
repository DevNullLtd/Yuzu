#include "auth_routes.hpp"
#include "rate_limiter.hpp" // write_rate_limited_response (#8307)
#include "request_credential_pin.hpp"
#include "oidc_writer_gate.hpp"

#include "refusal_log_throttle.hpp"
#include "token_admin_eligibility.hpp"
#include <yuzu/log_token.hpp> // log_key_token: the IdP callback error parameters in a log line
#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_db.hpp>
#include <yuzu/server/server.hpp>

#include <spdlog/spdlog.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <shared_mutex>
#include <string_view>

#include "admin_gate.hpp"
#include "authz_topology_floor.hpp"
#include "body_cap_policy.hpp" // resolve_body_cap — path_class label for the service-scope deny metric (#2298 PR 3)
#include "client_key_http.hpp"
#include "default_certs.hpp" // detect_hostname — the server name on the landing page's slim bar
#include "deprovision_deny_split.hpp" // record_deprovision_deny_split — ADR-2001 #3069 shared split
#include "engine_principal_store.hpp"
#include "home_ui.hpp" // the landing and sign-in page (GET /home; GET /login redirects there)
#include "http_route_sink.hpp"
#include "legacy_self_service_allow.hpp"
#include "mcp_policy.hpp"
#include "mfa_entropy_signal.hpp" // #6995 — the MFA CSPRNG-failure counter (not a store outage)
#include "mfa_qr.hpp"
#include "mfa_step_up.hpp"
#include "step_up_gate.hpp"
#include "stream_attach.hpp"
#include "oidc_principal.hpp" // oidc_principal_id — ADR-2001 §5 single principal-string builder
#include "deprovision_revoke.hpp" // revoke_deprovision_credentials (orphaned-link repoint)
#include "oidc_scim_link.hpp" // link_oidc_login_to_scim — ADR-2001 §2/D2 login-site orchestration
#include "password_policy.hpp" // #5342 — password_exceeds_max (the /login max)
#include "principal_class.hpp"
#include "rest_a4_envelope_http.hpp" // detail::a4_denial — the unified A4 denial wrapper (#1470)
#include "request_activity.hpp"      // session_touch_for_request: is this the operator's activity
#include "saml_principal.hpp"  // saml_principal_id / is_valid_saml_component — ADR-2001 PR4a
#include "saml_scim_link.hpp"  // link_saml_login_to_scim — ADR-2001 PR4a login-site orchestration
#include "service_minter_authority.hpp" // authz::service_minter_check: the minting account's bound
#include "service_scope_policy.hpp" // authz::service_scope_global_safe — #2298 PR 3 default-deny table
#include "session_store.hpp" // LocalMfaProof: the verified {generation, instant} a mint or stamp carries (#6079)
#include "unauthenticated_response.hpp" // respond_session_unreadable
#include "web_utils.hpp" // audit_token — CWE-117 neutralisation for the audit-failure warn

#include <yuzu/version.hpp> // kVersionString — the version on the landing page's slim bar
#include <yuzu/server/auth.hpp>

#include <ctime>

#include <nlohmann/json.hpp>

namespace yuzu::server {

namespace {

// Max stored length of a JIT-elevation justification (anti audit-row bloat). The
// operator-supplied reason is sanitised (control bytes → space) and truncated to
// this before it reaches the audit detail.
constexpr std::size_t kMaxJustificationLength = 1024;

// Reason label for yuzu_auth_read_degrade_total (#2396 / #2401). Distinguishes
// a transient pool-acquire outage (StoreBusy — the shared pool's
// connect-backoff breaker fast-failing, or pool saturation; the class the
// bounded acquire-retry rides out) from a query that RAN and errored
// (QueryFailed / WriteFailed) and from an undecryptable/absent secret
// (SecretUnavailable) — so SRE can tell a transient retry-storm apart from a
// uniform outage instead of reading one flat counter. Closed label set,
// pre-seeded in server.cpp. Any error that is not is_store_unavailable() must
// never reach a 503 degrade site, so the default ("query_error") is a
// belt-and-braces fallback, not an expected path.
//
// #6995: `AuthDBError::EntropyUnavailable` MUST NEVER be passed here. It is inside
// is_store_unavailable() (so it stays a fail-closed 503) but is not a store outage, and the
// default arm would silently label it `query_error` -- the misattribution that change removed.
// The one caller tests is_entropy_failure() first and counts the fault elsewhere.
[[nodiscard]] const char* degrade_reason(AuthDBError e) noexcept {
    switch (e) {
    case AuthDBError::StoreBusy:
        return "pool_acquire_timeout"; // matches the yuzu_*_read_degrade_total family
    case AuthDBError::RowLockTimeout:
        return "row_lock_timeout"; // #8215: a stalled row holder, NOT an exhausted pool
    case AuthDBError::SecretUnavailable:
        return "secret_unavailable";
    default:
        return "query_error";
    }
}

// The audit `cause=` token for a refused local-session mint (#6079). `kNone` with an empty token
// and `kPersistFailed` are the two the pre-binding code already reported as one "undifferentiated"
// cause; the rest name what the mint's own recheck or write found, so the evidence says whether
// the account changed under the login or the verification instant was unusable.
[[nodiscard]] const char* mint_denial_cause(auth::AuthManager::MintDenial d) noexcept {
    using D = auth::AuthManager::MintDenial;
    switch (d) {
    case D::kPersistFailed:
        return "persist_failed";
    case D::kVerificationFutureDated:
        return "verification_future_dated";
    case D::kRoleChanged:
        return "role_changed";
    case D::kCredentialChanged:
        return "credential_changed";
    case D::kFactorChanged:
        return "factor_changed";
    case D::kRecheckUnavailable:
        return "recheck_unavailable";
    case D::kNone:
        break;
    }
    return "undifferentiated";
}

// Max stored length of a single sanitised detail value (e.g. an OIDC
// display name or email). These are short identity labels, not free-text
// justifications, so the cap is much tighter than kMaxJustificationLength.
constexpr std::size_t kMaxDetailValueLength = 128;

// The A4 denial envelope has moved to detail::a4_denial in
// rest_a4_envelope_http.hpp (#1470 — folded into the one unified builder so
// require_admin / require_permission / require_scoped_permission and the
// service-scope gates all emit the same shape with a correlation_id and, where
// known, the structured "<securable_type>:<operation>" permission field).
// Callers below use detail::a4_denial(res, code, msg, {.permission = ...}).

// system_clock time_point → ISO-8601 UTC ("YYYY-MM-DDTHH:MM:SSZ"). Mirrors
// guardian_ingest.cpp's ts_to_iso8601 / rest_api_v1.cpp's iso_now pattern —
// the established per-file idiom for this codebase (no shared formatter
// header exists yet). Used for JIT elevation's `expires_at` (follow-up B,
// security review 2026-06-30): since HA WS-1/1a (ADR-2002 §4) the elevation
// window is itself wall-clock (`system_clock`, durably persisted), so this
// formats the absolute `elevated_until` directly — no steady→system projection.
std::string iso8601_utc(std::chrono::system_clock::time_point tp) {
    std::time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm{};
#if defined(_WIN32)
    // gmtime_s returns nonzero on failure — don't silently format a
    // zero-inited tm as 1970-01-01 (L1, adversarial review).
    if (gmtime_s(&tm, &t) != 0)
        return "invalid-time";
#else
    if (gmtime_r(&t, &tm) == nullptr)
        return "invalid-time";
#endif
    char buf[32] = {};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return std::string(buf);
}

/// Boundary-aware cookie-value extractor.
///
/// Splits the Cookie header on ";" — tolerating both the RFC 6265 §4.2.1
/// canonical "; " separator and a bare ";" (some clients/proxies omit the
/// trailing space) by skipping leading whitespace in each segment — and
/// performs an exact-name match so a cookie named "foo__Host-yuzu_saml_bind"
/// cannot shadow "__Host-yuzu_saml_bind".  Returns the value string or empty.
///
/// DOES NOT alter extract_session_cookie (which has a separate legacy call
/// site and is not affected by the SAML binding-cookie shadowing risk).
static std::string find_cookie_value(const std::string& hdr, const std::string& name) {
    const std::string prefix = name + "=";
    std::size_t pos = 0;
    while (pos < hdr.size()) {
        // Tolerate "; " and bare ";" separators: skip optional leading whitespace.
        while (pos < hdr.size() && (hdr[pos] == ' ' || hdr[pos] == '\t')) ++pos;
        const auto delim   = hdr.find(';', pos);
        const auto seg_end = (delim == std::string::npos) ? hdr.size() : delim;
        const auto seg_len = seg_end - pos;
        // Exact name match: segment starts with "name=" and is at least that long.
        if (seg_len >= prefix.size() &&
            hdr.compare(pos, prefix.size(), prefix) == 0) {
            return hdr.substr(pos + prefix.size(), seg_len - prefix.size());
        }
        if (delim == std::string::npos) break;
        pos = delim + 1; // advance past ";"
    }
    return {};
}

/// OIDC browser-binding cookie. The name follows the transport the way the session cookie picks
/// its `Secure` attribute (`session_cookie_attrs`): behind TLS the `__Host-` prefix (browser-
/// enforced Secure + Path=/ + no Domain, as SAML's binding cookie) is used; on plain http a
/// `__Host-` cookie would be rejected by the browser, so the unprefixed name is used. Both
/// sides derive the name from the same flag.
///
/// SameSite=Lax, not SAML's None: the IdP returns to /auth/callback by a top-level GET
/// navigation, which a Lax cookie accompanies; a Lax cookie is not sent on subrequests or
/// POSTs. (SAML needs None only because its assertion arrives as a POST.) This relies
/// on the default `query` response mode; a `form_post` return would not carry a Lax cookie.
/// Max-Age=600 matches the pending flow's TTL (OidcProvider::kChallengeTtl).
static const char* oidc_bind_cookie_name(bool https) {
    return https ? "__Host-yuzu_oidc_bind" : "yuzu_oidc_bind";
}
static std::string oidc_bind_cookie_set(bool https, const std::string& secret) {
    return std::string(oidc_bind_cookie_name(https)) + "=" + secret +
           "; Path=/; HttpOnly; SameSite=Lax; Max-Age=600" + (https ? "; Secure" : "");
}
static std::string oidc_bind_cookie_clear(bool https) {
    return std::string(oidc_bind_cookie_name(https)) +
           "=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (https ? "; Secure" : "");
}

// A probe (`has_permission`, `probe_admin`, `probe_permission`, `probe_fleet_read`,
// `probe_global_list_read`) in flight on this thread. It runs its gate unchanged. `require_auth`,
// the first step of every gate, records the session the GATE authenticated in the innermost scope,
// and `audit_log` withholds a row ONLY when that session is an interactive cookie sign-in
// (`denial_row_may_be_withheld`). The decision therefore rests on the one lookup that also
// decided the verdict: a second lookup (at probe entry, or at the write) can disagree with the
// gate when a request carries both a cookie and a bearer token and a store flaps in between, and a
// token caller's denial row must never be withheld by a probe. thread_local because httplib serves
// a request start to finish on one thread and the gates are synchronous, so a probe never leaks
// into another request's audit writes.
//
// TWO production exceptions to "a token caller's row is never withheld". The first is the
// read-tier probe, `AuthRoutes::probe_permission_for_read_tier` (#4654): it sets
// `withhold_all`, and every row written through `audit_log` is withheld for every credential
// class, because a tier or scope answer is not an access attempt. The second is not a probe: a
// stream recheck (#7815). `AuthRoutes::fleet_read_for_stream_recheck` sets `stream_recheck` and an
// `injected_session`; while the marker is set, `require_auth` returns the injected session
// instead of resolving the request (so the recheck does not slide a cookie session's idle window
// and does not read the credential twice), and `audit_log` withholds EVERY row for every caller
// class (a recheck that ran once per stream per tick would otherwise write a row per tick on a
// degraded store, and after a revoke could not resolve who to attribute it to). The stream's own
// close row, written with the attach-time principal, replaces them. The `stream_recheck` marker is set
// in that one function and nowhere else, and this type is file-local: nothing outside this file can build a
// scope, so no request path can reach the injection.
struct AuditProbeScope;
thread_local AuditProbeScope* g_probe_scope = nullptr;

// The request the last `resolve_session` on this thread could not read a session for, or null
// (`AuthRoutes::session_unreadable`). Reset by every resolution, compared by address only.
// Address equality does not tell requests apart (httplib reuses the same stack slot for every
// request on a thread), so the reset in `resolve_session_unbound` is the only discriminator:
// every reader must run after a resolution of its own request.
thread_local const httplib::Request* g_unreadable_session_request = nullptr;

bool is_sign_out_request(const httplib::Request& req) {
    return req.method == "POST" && req.path == "/logout";
}

struct AuditProbeScope {
    std::optional<auth::Session> session; ///< what the gate's `require_auth` resolved, once
    std::optional<auth::Session> injected_session; ///< stream recheck only: see above
    bool stream_recheck = false;                   ///< stream recheck only: see above
    /// When true, `audit_log` writes NOTHING while this scope is the innermost one, for every
    /// credential class. Used only by `probe_permission_for_read_tier` (#4654 owner ruling R6,
    /// 2026-12-12; the outbound request read scope asks it too): a tier or scope answer is not an
    /// access attempt, so even a token or engine caller's denial row is withheld there. Every other
    /// probe leaves it false and keeps the cookie-only rule above.
    bool withhold_all{false};
    AuditProbeScope* prev;
    AuditProbeScope() : prev(g_probe_scope) { g_probe_scope = this; }
    ~AuditProbeScope() { g_probe_scope = prev; }
    AuditProbeScope(const AuditProbeScope&) = delete;
    AuditProbeScope& operator=(const AuditProbeScope&) = delete;
};

// The remediation for a supervised-tier token refused on a non-MCP transport. The generic text
// names the flow; a pair with a named MCP tool also names the tool and what it needs, because
// the contract (a required idempotency_key, the approval_id on the repeat call) cannot be
// guessed from "ticket-then-recall". A route with NO MCP twin must not be pointed at a ticket
// flow that does not exist for it: it says the route needs a credential without an MCP tier or a
// browser session. That is why the REQUEST PATH is an input: the pair alone cannot tell the
// definition tools' REST twins from the response-templates routes, which share the pair and have
// no tool. EXTEND this function when a pair gains a tool, never fork.
std::string approval_gated_remediation(std::string_view securable_type, std::string_view operation,
                                       std::string_view path,
                                       const AuthRoutes::ApprovalGatedToolsFn& tools_for_pair) {
    if (securable_type == "Workflow" && operation == "Execute")
        return "this operation is approval-gated for the supervised MCP tier; call the MCP "
               "execute_workflow tool (POST /mcp/v1/) with an idempotency_key: the first call "
               "returns an approval_id, and once an administrator approves it, repeat the same "
               "call with that approval_id. A person can also run it from the dashboard";
    if (securable_type == "OutboundRequest" && operation == "Execute")
        return "this operation is approval-gated for the supervised MCP tier; call the MCP "
               "submit_outbound_request tool (POST /mcp/v1/) with a caller_key, or "
               "submit_outbound_request_batch for up to 25 requests in one call, with a "
               "caller_key for every item: the first call "
               "returns an approval_id, and once a second administrator with MFA approves it, "
               "repeat the same call with that approval_id and the same caller_key. The approval "
               "covers the submit, not the send; a call without the approval_id returns the "
               "pending "
               "ticket for the same arguments, or mints a new one";
    if (securable_type == "OutboundRequest" && operation == "Write") {
        // The preview route has its own tool; the three operator-action routes name theirs.
        const bool preview = path.size() >= 8 && path.substr(path.size() - 8) == "/preview";
        if (preview)
            return "this operation is approval-gated for the supervised MCP tier; call the MCP "
                   "preview_outbound_request tool (POST /mcp/v1/): the first call returns an "
                   "approval_id, and once a second administrator with MFA approves it, repeat "
                   "the same call with that approval_id. The approval covers the preview of the "
                   "request; a call without the approval_id returns the pending ticket for the "
                   "same arguments, or mints a new one";
        return "this operation is approval-gated for the supervised MCP tier; call the MCP "
               "cancel_outbound_request, resolve_outbound_request or replay_outbound_request "
               "tool (POST /mcp/v1/): the "
               "first call returns an approval_id, and once a second administrator with MFA "
               "approves it, repeat the same call with that approval_id. The approval covers "
               "the operator action on the request; a call without the approval_id returns the "
               "pending ticket for the same arguments, or mints a new one";
    }
    // Routes with no MCP tool: the response-templates routes of a definition (the other
    // InstructionDefinition:Write routes are twinned by the definition authoring tools below),
    // and any pair NO served tool maps to (product pack install and uninstall, the REST-only
    // pairs), derived from the catalogue so a pair that gains a tool, or loses one, needs no edit
    // here.
    if (!tools_for_pair)
        return "this operation is approval-gated for the supervised MCP tier; use the matching MCP "
               "tool (POST /mcp/v1/), where the first call returns an approval_id and, once an "
               "administrator approves it, the identical call with that approval_id runs, or use a "
               "credential without an MCP tier or a signed-in browser session";
    const std::vector<std::string> pair_tools = tools_for_pair(securable_type, operation);
    const bool no_mcp_tool =
        pair_tools.empty() ||
        (securable_type == "InstructionDefinition" && operation == "Write" &&
         path.find("/response-templates") != std::string_view::npos);
    if (no_mcp_tool)
        return "this operation is approval-gated for the supervised MCP tier and this route has "
               "no MCP tool to take an approval ticket; use a credential without an MCP tier or "
               "a signed-in browser session";
    if (securable_type == "InstructionDefinition" && operation == "Write")
        return "this operation is approval-gated for the supervised MCP tier; call the matching "
               "MCP tool (create_definition, update_definition, import_definition or "
               "save_definition_yaml, POST /mcp/v1/): the first call returns an approval_id, and "
               "once an administrator approves it, repeat the same call with that approval_id. "
               "update_definition and an id-bearing save_definition_yaml must also carry the "
               "version you read (expected_updated_at / updated_at)";
    if (securable_type == "InstructionDefinition" && operation == "Delete")
        return "this operation is approval-gated for the supervised MCP tier; call the MCP "
               "delete_definition tool (POST /mcp/v1/): the first call returns an approval_id, "
               "and once an administrator approves it, repeat the same call with that "
               "approval_id";
    // The pair has served tools, but this route is not one of them: the route itself has no
    // ticket flow, and a tool on the same pair may do something else. Name the tools and say so.
    std::string tools;
    for (const auto& t : pair_tools)
        tools += (tools.empty() ? "" : ", ") + t;
    return "this operation is approval-gated for the supervised MCP tier and this route has no "
           "ticket flow of its own. The MCP tools that take an approval ticket (the "
           "ticket-then-recall flow) for this permission are: " +
           tools +
           " (POST /mcp/v1/): the first call returns an approval_id, and once an administrator "
           "approves it, repeat the same call with that approval_id. If none of them does what "
           "this route does, use a credential without an MCP tier or a signed-in browser "
           "session";
}

// The ONE place a CredentialReadMode is interpreted: true == read the durable row, false == a
// cache may answer. There is deliberately NO `default:`, so a new enumerator is a -Wswitch
// diagnostic here instead of a silent fall-through to the weaker (cached) read. A value outside
// the enumerators (reachable only through a cast) takes the durable read, the stronger one.
bool reads_durable_row(auth::CredentialReadMode mode) noexcept {
    switch (mode) {
    case auth::CredentialReadMode::kCached:
        return false;
    case auth::CredentialReadMode::kAuthoritative:
        return true;
    }
    return true;
}

} // namespace

namespace detail {

// See declaration + full rationale in auth_routes.hpp. Lives in the named
// `detail` namespace (not the anonymous one above) so unit tests can link
// against it directly — mirrors the rest_a4_envelope.hpp pattern.
std::string sanitize_detail_value(std::string_view v) {
    // log_key_token first: it folds UTF-8 C1 controls (U+0080-U+009F) and the Unicode line
    // separators (U+2028/U+2029), which the byte loop below cannot see (WP04).
    const std::string folded = ::yuzu::log_key_token(v);
    std::string out;
    out.reserve(std::min(folded.size(), kMaxDetailValueLength));
    for (char c : folded) {
        const auto uc = static_cast<unsigned char>(c);
        out.push_back((c == ';' || c == '=' || c == '\r' || c == '\n' || uc < 0x20 || uc == 0x7F)
                          ? '_'
                          : c);
    }
    if (out.size() > kMaxDetailValueLength) {
        out.resize(kMaxDetailValueLength);
        std::size_t i = out.size();
        while (i > 0 && (static_cast<unsigned char>(out[i - 1]) & 0xC0) == 0x80)
            --i;
        if (i > 0) {
            const unsigned char lead = static_cast<unsigned char>(out[i - 1]);
            const std::size_t seq_len =
                lead < 0x80 ? 1 : lead < 0xE0 ? 2 : lead < 0xF0 ? 3 : 4;
            if (out.size() - (i - 1) < seq_len)
                out.resize(i - 1);
        }
    }
    return out;
}

std::string neutralise_saml_error(std::string_view err) {
    return sanitize_detail_value(::yuzu::log_key_token(err));
}

} // namespace detail

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

AuthRoutes::AuthRoutes(Config& cfg, auth::AuthManager& auth_mgr, RbacStore* rbac_store,
                       ApiTokenStore* api_token_store, AuditStore* audit_store,
                       ManagementGroupStore* mgmt_group_store, TagStore* tag_store,
                       AnalyticsEventStore* analytics_store, std::shared_mutex& oidc_mu,
                       std::unique_ptr<oidc::OidcProvider>& oidc_provider,
                       saml::SamlProvider* saml_provider)
    : cfg_(cfg), auth_mgr_(auth_mgr), rbac_store_(rbac_store), api_token_store_(api_token_store),
      audit_store_(audit_store), mgmt_group_store_(mgmt_group_store), tag_store_(tag_store),
      analytics_store_(analytics_store), oidc_mu_(oidc_mu), oidc_provider_(oidc_provider),
      saml_provider_(saml_provider) {
    // Pre-seed the closed label set of the SSO-administrator token decision (#5182), so a
    // rate over a label that has not fired yet reads 0 and not "no data".
    if (auto* m = auth_mgr_.metrics_registry()) {
        for (const char* result : kTokenAdminResults)
            m->counter(kTokenAdminMetric, {{"result", result}});
    }
}

// ---------------------------------------------------------------------------
// Static utilities
// ---------------------------------------------------------------------------

std::string AuthRoutes::extract_session_cookie(const httplib::Request& req) {
    auto cookie = req.get_header_value("Cookie");
    const std::string prefix = "yuzu_session=";
    auto pos = cookie.find(prefix);
    if (pos == std::string::npos)
        return {};
    pos += prefix.size();
    auto end = cookie.find(';', pos);
    return cookie.substr(pos, end == std::string::npos ? end : end - pos);
}

auth::DurableMfaProof AuthRoutes::durable_mfa_proof_for(const httplib::Request& req,
                                                        const auth::Session& session) const {
    // Only a local cookie session has a stored proof; every other principal class is "no such
    // session" here, so a bearer or federated caller never reaches the session store. The cookie
    // is the one `resolve_session_unbound` validated for a local session (a bearer credential
    // resolves to an API-token session, never a local one).
    if (session.auth_source != "local")
        return auth::DurableMfaProof{.source = auth::DurableMfaProof::Source::kAbsent};
    const auto durable =
        auth_mgr_.read_durable_mfa_proof(extract_session_cookie(req), session.username);
    // A local binding decision needs the stored generation to be trustworthy; while the rebind
    // guard is not observed in force the row is unavailable, never a bound proof. Not applied
    // in `read_durable_mfa_proof` itself: the OIDC approver reads that directly and a binding
    // does not apply to an SSO session.
    if (durable.source == auth::DurableMfaProof::Source::kRow &&
        !auth_mgr_.stored_binding_trustworthy())
        return auth::DurableMfaProof{.source = auth::DurableMfaProof::Source::kUnavailable,
                                     .binding_untrusted = true};
    // A validation that could not run: the read is unavailable and TRANSIENT (the approver
    // gate keeps its retry hint; the central gate's text says to check the runbook if retrying
    // does not clear it); the next read validates afresh.
    if (durable.source == auth::DurableMfaProof::Source::kRow &&
        !auth_mgr_.stored_binding_read_confirmed(durable))
        return auth::DurableMfaProof{.source = auth::DurableMfaProof::Source::kUnavailable};
    return durable;
}

std::string AuthRoutes::session_correlator(const httplib::Request& req) {
    const auto cookie = extract_session_cookie(req);
    if (cookie.empty())
        return {};
    try {
        return auth::AuthManager::sha256_hex(cookie);
    } catch (const std::exception& e) {
        spdlog::debug(
            "AuthRoutes::session_correlator: session_id digest failed, recording empty: {}",
            e.what());
        return {};
    }
}

std::string AuthRoutes::url_decode(const std::string& s) {
    // Use a hexval lookup instead of std::stoul so that malformed percent-
    // sequences ("%GH", "%G", bare "%") never throw std::invalid_argument and
    // 500 the request.  A malformed sequence is emitted literally — valid
    // input behaviour (well-formed %HH + '+') is unchanged.
    // Mirrors yuzu::server::url_decode in web_utils.hpp; kept as a static
    // member so callers that already depend on AuthRoutes::url_decode
    // (OIDC/login/SAML form parsing) do not need include changes.
    auto hexval = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hexval(s[i + 1]);
            const int lo = hexval(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out += static_cast<char>((hi << 4) | lo);
                i += 2;
                continue;
            }
            out += s[i]; // malformed → emit literal '%'
        } else if (s[i] == '+') {
            out += ' ';
        } else {
            out += s[i];
        }
    }
    return out;
}

std::string AuthRoutes::extract_form_value(const std::string& body, const std::string& key) {
    auto needle = key + "=";
    std::size_t search_from = 0;
    for (;;) {
        auto pos = body.find(needle, search_from);
        if (pos == std::string::npos)
            return {};
        // Boundary check: only accept a match at the very start of the body
        // or immediately after an '&' field separator. Without this, a
        // field name that merely ENDS in `key` (e.g. an attacker-supplied
        // "fooSAMLResponse=attacker&SAMLResponse=real") would shadow the
        // genuine field.
        if (pos == 0 || body[pos - 1] == '&') {
            pos += needle.size();
            auto end = body.find('&', pos);
            auto raw = body.substr(pos, end == std::string::npos ? end : end - pos);
            return url_decode(raw);
        }
        search_from = pos + 1;
    }
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

AuthRoutes::OidcAdminBinding AuthRoutes::current_oidc_admin_binding() const {
    // A Settings save rewrites both under the exclusive lock, so take them together, the same
    // way the sign-in callback reads the group.
    yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
    std::shared_lock oidc_lock(oidc_mu_);
    // Without an issuer and a client id there is no OIDC configuration for a recorded sign-in
    // to belong to.
    if (cfg_.oidc_issuer.empty() || cfg_.oidc_client_id.empty())
        return {};
    return {cfg_.oidc_admin_group, cfg_.oidc_issuer};
}

std::optional<auth::Session> AuthRoutes::synthesize_token_session(const ApiToken& api_token,
                                                                  bool count_role_cap) {
    // F4 (Hermes pass-2 HIGH H3): explicit three-way branch on the PERSISTED
    // `principal_kind` field — never on the shape of `principal_id` (design
    // doc §6/decision 7; the "engine:" prefix is defense-in-depth/
    // readability, not the discriminator). The DB CHECK constraint normally
    // limits this column to {"human","engine"}, but this is a
    // defense-in-depth chokepoint: an out-of-allowlist value (e.g. "" from a
    // NULL cell, or anything else a corrupted row / a bypassed CHECK could
    // produce) must never silently fall through to the human branch — that
    // would attribute an unknown/corrupted principal_kind as a fully
    // privileged human session. Fail closed instead.
    if (api_token.principal_kind != "human" && api_token.principal_kind != "engine") {
        spdlog::error(
            "synthesize_token_session: token principal_id='{}' has out-of-allowlist "
            "principal_kind='{}' — refusing to synthesize a session (DB corruption or a "
            "bypassed CHECK constraint)",
            ::yuzu::log_key_token(api_token.principal_id),
            ::yuzu::log_key_token(api_token.principal_kind));
        return std::nullopt;
    }

    if (api_token.principal_kind == "human") {
        // ---- human branch ---------------------------------------------
        // No longer byte-identical to pre-#2021 behavior: a service-scoped
        // token's role is now floored below, rather than always resolved
        // from the creator's live role (see the scope_service branch).
        auth::Session synth;
        synth.username = api_token.principal_id;
        // #1837: no separate display label is stored for a token; fall back to
        // the principal id itself (matches the pre-#1837 behavior for local
        // principals, and is the best available label for a stable SSO id with
        // no live session to render a human name from — there is no persistent
        // principal→display-name directory; see #1852).
        synth.display_name = api_token.principal_id;
        synth.auth_source = api_token.mcp_tier.empty() ? "api_token" : "mcp_token";
        synth.token_scope_service = api_token.scope_service;
        synth.mcp_tier = api_token.mcp_tier;
        synth.api_token_id = api_token.token_id;
        synth.principal_kind = "human";

        if (!api_token.scope_service.empty()) {
            // A service-scoped token is capped at the user floor regardless of
            // the minter's live role: its authority is resolved by the gates, not
            // here. ITServiceOwner (an RBAC grant) is the ceiling, and the gates
            // also require the minting account to be active and to hold the pair
            // under RBAC. The minter's legacy role never adds authority.
            // require_admin() already denies every
            // service-scoped token outright on token_scope_service alone
            // (below, pre-dating this cap) — the exposure this closes is the
            // OTHER consumers of role/effective_role() that have no such
            // independent guard: a service-scoped token minted by a
            // currently-admin user inherited `role == admin` and satisfied
            // the workflow/instruction step-approval gates' inline
            // `effective_role(*session) == admin` check (workflow_routes.cpp,
            // meant to require a human decision) and MCP bundle-ownership's
            // raw `session->role == admin` check (mcp_server.cpp).
            synth.role = auth::Role::user;
            // Fires on every service-scoped session, not just when the cap
            // changed the outcome — proving "changed the outcome" needs the
            // creator's live role, i.e. the very get_user_role() lookup this
            // branch deliberately skips (see the else branch's comment).
            // This is a debuggability signal ("the cap is active for this
            // token"), not an anomaly counter — there is no expected-vs-
            // unexpected split to alert on here.
            // Not on a stream recheck (#7815): it would count one session every tick.
            if (auto* m = count_role_cap ? auth_mgr_.metrics_registry() : nullptr) {
                m->counter("yuzu_auth_service_token_role_capped_total").increment();
            }
        } else {
            // Resolve the creator's actual legacy role fresh (not unconditional
            // admin). get_user_role() queries the current role on every call, so
            // a creator who's been demoted since the token was issued will
            // produce a user-role session.
            //
            // #4068: both NotFound and DbError floor to Role::user HERE ON
            // PURPOSE - flooring only lowers privilege, so it is safe in either
            // case, and a 503 on every token request during a PG blip is a much
            // larger behaviour change. A DbError is still signalled by
            // `yuzu_auth_get_user_role_store_error_total` (incremented inside
            // get_user_role()). The floor is kept; `role_unread` records that a store error
            // (never a missing account) produced it, for the one gate that answers a retryable
            // 503 when the admin role it would refuse for could not be read.
            auto legacy_role = auth_mgr_.get_user_role(api_token.principal_id);
            synth.role = legacy_role.value_or(auth::Role::user);
            synth.role_unread =
                !legacy_role && legacy_role.error() == auth::AuthManager::GetUserRoleError::DbError;

            // ---- SSO administrator authority (#5182) ----------------------------
            // Only ever raises `user` to `admin`, and only on a definite yes from every
            // source: an eligible token, the owner's grant and fresh group record, and the
            // token's own durable row. Every unknown leaves `user`; a row that is
            // definitively dead gives no session. Nothing is cached, here or per request:
            // a reused yes would keep authority after it was withdrawn. The two reads are
            // lock-free, each on its own lease, never nested.
            const bool role_unanswered = synth.role_unread;
            if (role_unanswered || (legacy_role && *legacy_role == auth::Role::user)) {
                const auto policy = make_token_admin_policy(cfg_.sso_admin_token_max_lifetime_days);
                const auto eligibility_of = [&policy](const ApiToken& t) {
                    return token_admin_eligibility(t.principal_kind, t.principal_id,
                                                   t.scope_service, t.mcp_tier, t.lifetime_origin(),
                                                   t.expires_at, policy);
                };
                // Not counted on a stream recheck (#7815): it would count one session every
                // tick.
                const auto count = [&](const char* result) {
                    if (auto* m = count_role_cap ? auth_mgr_.metrics_registry() : nullptr)
                        m->counter(kTokenAdminMetric, {{"result", result}}).increment();
                };
                const auto log_unanswered = [&api_token](const char* read) {
                    static RefusalLogThrottle throttle;
                    if (throttle.should_warn(read))
                        spdlog::error("SSO administrator token authority: the {} read could not "
                                      "be answered; the token of '{}' is treated as a user",
                                      read, ::yuzu::log_key_token(api_token.principal_id));
                };

                switch (eligibility_of(api_token)) {
                case TokenAdminEligibility::kEligible: {
                    if (role_unanswered) {
                        count("unavailable");
                        log_unanswered("account role");
                        break;
                    }
                    const auto binding = current_oidc_admin_binding();
                    const auto authority =
                        rbac_store_
                            ? rbac_store_->sso_principal_admin_authority(
                                  api_token.principal_id, binding.admin_group, binding.issuer,
                                  std::chrono::seconds(policy.fact_freshness_secs()))
                            : SsoAdminAuthority::kUnavailable;
                    if (authority == SsoAdminAuthority::kNoGrant) {
                        count("no_grant");
                    } else if (authority == SsoAdminAuthority::kNoGroupFact) {
                        count("no_group_fact");
                    } else if (authority != SsoAdminAuthority::kHeld) {
                        count("unavailable");
                        log_unanswered("grant");
                    } else {
                        // The token was authenticated from a cache up to 60 s old. Read its
                        // own row, and no other credential's, before it acts as admin.
                        ApiTokenStore::AuthoritativeRow current;
                        if (api_token_store_)
                            current = api_token_store_->token_row_authoritative(api_token.token_id);
                        using State = ApiTokenStore::AuthoritativeRow::State;
                        if (current.state == State::kNotLive) {
                            count("token_not_live");
                            return std::nullopt;
                        }
                        if (current.state != State::kLive || !current.row) {
                            count("token_unavailable");
                            log_unanswered("token row");
                        } else if (current.row->principal_id != api_token.principal_id ||
                                   current.row->principal_kind != api_token.principal_kind ||
                                   eligibility_of(*current.row) !=
                                       TokenAdminEligibility::kEligible) {
                            count("token_changed");
                        } else {
                            synth.role = auth::Role::admin;
                            count("admin");
                        }
                    }
                    break;
                }
                case TokenAdminEligibility::kLifetimeUnbounded:
                case TokenAdminEligibility::kLifetimeTooLong:
                case TokenAdminEligibility::kLifetimeInvalid:
                    count("lifetime_ineligible");
                    break;
                // Not a plain single-sign-on user token: the rule does not apply to it.
                case TokenAdminEligibility::kNotHuman:
                case TokenAdminEligibility::kNotSso:
                case TokenAdminEligibility::kServiceScoped:
                case TokenAdminEligibility::kMcpTier:
                    break;
                }
            }
        }

        return synth;
    }

    // ---- engine branch (design doc §6) -------------------------------------
    // The session IS the engine principal: no creating-user re-attribution,
    // no get_user_role (there is no user row to consult — that would either
    // 401 spuriously or, worse, silently borrow a namesake human's role).
    auth::Session synth;
    synth.username = api_token.principal_id; // "engine:<slug>"
    synth.display_name = api_token.principal_id;
    synth.auth_source = "engine_token"; // sixth auth_source value, see auth_types.hpp
    synth.token_scope_service = api_token.scope_service;
    synth.mcp_tier = api_token.mcp_tier;
    synth.api_token_id = api_token.token_id;
    synth.principal_kind = "engine";
    // Legacy Role enum is pinned to the floor — real authority comes from
    // RBAC assignments resolved elsewhere (§4), never from this field for an
    // engine session.
    synth.role = auth::Role::user;

    // engine_principal_store_ not yet wired (server.cpp/T8) → fail closed:
    // an engine-kind token synthesizes NO session rather than an
    // unauthenticated one silently passing through with floor privileges.
    if (!engine_principal_store_) {
        return std::nullopt;
    }

    auto lookup = engine_principal_store_->get_for_auth(api_token.principal_id);
    switch (lookup.status) {
        case EngineLookupStatus::Active:
            return synth;
        case EngineLookupStatus::MissingOrRevoked:
            // Terminal, 401-class (store doc §3.1): the credential's backing
            // principal is dead (or never existed) — no session, no retry.
            return std::nullopt;
        case EngineLookupStatus::StoreUnreachable:
            // Retryable, 503-class (store doc §3.1) — distinct from the
            // terminal MissingOrRevoked case above in RETRY semantics only,
            // never in the authorization outcome: both deny here. Surfacing
            // the 503 end-to-end through require_auth (rather than the
            // generic 401 an empty optional produces) is a noted follow-on,
            // not required by this slice.
            return std::nullopt;
    }
    return std::nullopt; // unreachable — silences -Wreturn-type on an enum add
}

std::optional<auth::Session> AuthRoutes::resolve_session(const httplib::Request& req) {
    // One credential per request (request_credential_pin.hpp): the walk below falls through
    // cookie, Bearer and X-Yuzu-Token, so a later resolution is not guaranteed to land on the
    // credential the first one did. The pin is applied here, to whatever the walk returns, so no
    // path of it can skip it.
    auto session = resolve_session_unbound(req);
    if (session && !request_pin::admits(*session))
        return std::nullopt;
    return session;
}

std::optional<auth::Session> AuthRoutes::resolve_session_or_sign_out(const httplib::Request& req) {
    if (auto session = resolve_session(req))
        return session;
    if (!is_sign_out_request(req))
        return std::nullopt;
    const auto token = extract_session_cookie(req);
    if (token.empty() || token.size() > auth::kMaxSessionTokenLength)
        return std::nullopt;
    // Only a cookie this server has admitted is let through. Any other gets the ordinary
    // unauthenticated answer, so it writes no audit row. While the store cannot be read for it,
    // a same-site sign-out is still remembered (bounded, memory only): this server refuses the
    // cookie from then on, and a retry once the store answers again deletes the row.
    if (!auth_mgr_.session_admitted_here(token)) {
        if (session_unreadable(req) &&
            !browser_write_is_cross_site(
                /*auth_source=*/"", req.get_header_value("Host"), req.get_header_value("Origin"),
                req.get_header_value("Referer"), cfg_.csrf_trusted_origins, cfg_.https_enabled))
            auth_mgr_.record_unadmitted_sign_out(token);
        return std::nullopt;
    }
    auth::Session sign_out_only;
    sign_out_only.role = auth::Role::user;
    sign_out_only.auth_source.clear();
    return sign_out_only;
}

std::optional<auth::Session> AuthRoutes::resolve_session_unbound(const httplib::Request& req) {
    // The credential sources read here (Cookie, Authorization, X-Yuzu-Token) are mirrored by
    // health::request_carries_credential (health_routes.hpp), which decides whether /health
    // and /api/health resolve a session or charge the per-source budget. A new credential
    // source added below must also be added there.
    //
    // 1. Try session cookie (existing browser auth)
    g_unreadable_session_request = nullptr;
    auto token = extract_session_cookie(req);
    // Guard against oversized cookie values before passing to validate_session (#630).
    if (token.size() > auth::kMaxSessionTokenLength)
        return std::nullopt;
    // A request the page made by itself is read without sliding the idle window, and is told
    // apart when the session could not be read at all (`session_unreadable`). So is a sign-out:
    // sending it to sign-in would look as if the session had ended.
    bool unreadable = false;
    const bool sign_out = is_sign_out_request(req);
    const auto touch = session_touch_for_request(req);
    auto session = auth_mgr_.validate_session(token, touch, &unreadable,
                                              /*confirmation_age=*/nullptr,
                                              /*unnarrowed=*/sign_out);
    if (unreadable && (sign_out || touch == auth::SessionTouch::kNone))
        g_unreadable_session_request = &req;
    if (session) {
        // Lazily reap a passively-lapsed JIT elevation on the cookie chokepoint
        // (residual-risk follow-up A, security review 2026-06-30): there is no
        // background reaper, so the next authenticated request after a window
        // lapses is where the `role.elevation.expired` audit row is minted.
        // Uses audit_log_for_principal (not audit_log) because audit_log's
        // make_audit_event() itself calls resolve_session(req) — calling that
        // from inside resolve_session would re-enter the resolution. `session`
        // already carries the base role (Session::role is never the elevated
        // view), matching the `role.elevation.revoked` audit's principal_role.
        if (auto expired_user = auth_mgr_.reap_expired_elevation(token)) {
            audit_log_for_principal(req, "role.elevation.expired", "expired", *expired_user,
                                    auth::role_to_string(session->role), "User", *expired_user,
                                    "JIT admin elevation window lapsed");
        }
        return session;
    }

    // 2. Try Authorization: Bearer <token> (API token auth)
    auto auth_header = req.get_header_value("Authorization");
    if (auth_header.size() > 7 && auth_header.substr(0, 7) == "Bearer ") {
        auto raw = auth_header.substr(7);
        // Reject overly-long API tokens early to prevent DoS via expensive hash
        // operations in ApiTokenStore::validate_token() (#630).
        if (raw.size() <= auth::kMaxApiTokenLength) {
            if (api_token_store_) {
                auto api_token = api_token_store_->validate_token(raw);
                if (api_token)
                    return synthesize_token_session(*api_token);
            }
        }
    }

    // 3. Try X-Yuzu-Token header (alternative API token header)
    auto custom_header = req.get_header_value("X-Yuzu-Token");
    if (!custom_header.empty() && custom_header.size() <= auth::kMaxApiTokenLength &&
        api_token_store_) {
        auto api_token = api_token_store_->validate_token(custom_header);
        if (api_token)
            return synthesize_token_session(*api_token);
    }

    return std::nullopt;
}

auth::CredentialCheck AuthRoutes::engine_credential_state(const ApiToken& token,
                                                          auth::CredentialReadMode mode) const {
    using R = auth::CredentialCheck;

    // Mirrors the two gates synthesize_token_session applies AFTER the token row
    // validates. Kept beside revalidate_stream deliberately: if that function only
    // consults the api_tokens row, a live row is treated as live authority even
    // though a fresh request carrying the same header would be refused.

    // Gate 1: the principal_kind allowlist. An out-of-allowlist value means DB
    // corruption or a bypassed CHECK constraint; synthesize_token_session refuses to
    // mint a session for it, so an existing stream must not survive on it either.
    if (token.principal_kind != "human" && token.principal_kind != "engine") {
        return R::kRevoked;
    }
    if (token.principal_kind != "engine") {
        return R::kValid; // human tokens have no further backing-principal gate
    }

    // Gate 2: the engine principal must still be Active. Unwired store = fail closed,
    // matching synthesize_token_session (an engine token must never authenticate
    // through an unwired store).
    if (!engine_principal_store_) {
        return R::kRevoked;
    }
    // The ONE cached-lookup site (#2367). This function is only ever reached from
    // revalidate_stream, which two kinds of caller ask: the held-open MCP stream's per-tick
    // liveness re-check (kCached, below) and the workflow run's per-step boundary check
    // (kAuthoritative, next). Session synthesis and the on-behalf-of target check never come
    // here: they call get_for_auth and read through to Postgres every time (which is why this
    // method is private).
    if (reads_durable_row(mode)) {
        // A boundary check, not a timer tick: ask Postgres, never the 15 s liveness cache. Same
        // three-way mapping as below; nothing is reported stale because nothing was cached.
        // This also bypasses get_for_auth_revalidate's 5-10 s failure backoff (#2367), so under a
        // pool brownout every check pays for its own lease attempts. The bound (measured): a check makes at
        // most three reads (two token candidates and this row). A saturated pool makes each
        // wait at most 0.5 s, so about 4 s per boundary (the run asks twice when the first
        // answer is indeterminate, one second apart). A database that accepts connections but
        // does not answer costs the 10 s connect timeout on the first read of each attempt, about
        // 21 s per boundary. A read on a connection already leased to a database that stopped
        // answering did not return in 150 s in a test: no pool timeout bounds it and the run
        // deadline is re-tested only after the retry wait. It fails closed (kIndeterminate)
        // whenever a read returns.
        switch (engine_principal_store_->get_for_auth(token.principal_id).status) {
        case EngineLookupStatus::Active:
            return R::kValid;
        case EngineLookupStatus::MissingOrRevoked:
            return R::kRevoked;
        case EngineLookupStatus::StoreUnreachable:
            return R::kIndeterminate;
        }
        return R::kRevoked; // unreachable: fail closed on a future enum value
    }
    const auto engine = engine_principal_store_->get_for_auth_revalidate(token.principal_id);
    switch (engine.status) {
    case EngineLookupStatus::Active:
        // Propagate WHERE the answer came from, not just what it was. A cached
        // Active reported as plain kValid would reset the pump's grace clock,
        // making cache residency and the grace window additive — the stream
        // rides the cache, then gets a full FRESH grace window once it expires.
        // kValidStale keeps the pump measuring from the last AUTHORITATIVE
        // confirmation, so total survival stays bounded by the grace window.
        return engine.from_cache ? R::kValidStale : R::kValid;
    case EngineLookupStatus::MissingOrRevoked:
        // Terminal: the credential's backing principal is dead. Cut the stream now —
        // this is the revocation path the per-tick re-validation exists for.
        return R::kRevoked;
    case EngineLookupStatus::StoreUnreachable:
        // We asked and did not get an answer. Indeterminate, NOT revoked: the stream
        // rides out its bounded grace window rather than every engine stream on the
        // fleet dying together on a store blip (Decision 15(i), CH-4).
        return R::kIndeterminate;
    }
    return R::kRevoked; // unreachable — fail closed on a future enum value
}

bool AuthRoutes::revoke_before_relink(const httplib::Request& req, const std::string& principal) {
    constexpr const char* kAction = "auth.sso.relink_revoke";
    if (!api_token_store_ || !api_token_store_->is_open()) {
        spdlog::error("ADR-2001: no usable API token store, so the orphaned identity link of "
                      "'{}' is not repointed",
                      ::yuzu::log_key_token(principal));
        audit_log_for_principal(req, kAction, "failure", principal, "user", "User", principal,
                                "reason=api_token_store_unavailable");
        return false;
    }
    const auto revoked = revoke_deprovision_credentials(*api_token_store_, auth_mgr_, {principal});
    std::string detail = "reason=orphaned_link_reprovisioned;api_tokens_revoked=" +
                         std::to_string(revoked.api_tokens_revoked) +
                         ";sessions_revoked=" + std::to_string(revoked.sessions_revoked);
    if (!revoked.api_tokens_persisted)
        detail += ";api_tokens_db_error=true";
    if (!revoked.sessions_persisted)
        detail += ";sessions_db_error=true";
    if (!revoked.all_persisted())
        spdlog::error("ADR-2001: revoking {} of '{}' did not persist, so its orphaned identity "
                      "link is not repointed",
                      failed_legs_phrase(revoked), ::yuzu::log_key_token(principal));
    audit_log_for_principal(req, kAction, revoked.all_persisted() ? "success" : "failure",
                            principal, "user", "User", principal, detail);
    return revoked.all_persisted();
}

auth::CredentialCheck AuthRoutes::revalidate_stream(const httplib::Request& req,
                                                    const std::string& expected_principal,
                                                    auth::CredentialReadMode mode) {
    // The MCP stream pump and the workflow run's step boundary: a cookie read counts as activity
    // (the documented caveat in the header), and nobody wants the resolved session.
    return stream_credential_core(req, expected_principal, mode, auth::SessionTouch::kSlide,
                                  UnreadableCookie::kRevokes, nullptr, nullptr);
}

auth::CredentialCheck AuthRoutes::stream_credential_core(
    const httplib::Request& req, const std::string& expected_principal,
    auth::CredentialReadMode mode, auth::SessionTouch touch, UnreadableCookie unreadable_cookie,
    std::optional<auth::Session>* resolved, std::chrono::milliseconds* confirmation_age,
    std::optional<std::chrono::milliseconds>* unread_cookie_age) {
    using R = auth::CredentialCheck;
    std::chrono::milliseconds cookie_age{0};
    if (confirmation_age)
        *confirmation_age = cookie_age; // a token is read from its row: confirmed now

    // The invariant: a stream lives iff a FRESH request carrying these same headers
    // would still authenticate as `expected_principal`. So this must mirror
    // resolve_session's precedence EXACTLY — including its fall-through. An earlier
    // version returned kRevoked as soon as a cookie failed, which killed (every 3 s,
    // in a reconnect loop) a perfectly good token-authenticated stream that happened
    // to also carry a stale cookie from a browser jar or a cookie-injecting proxy.
    // It failed closed, but it was still wrong. A caller that pins the request to one credential
    // (the MCP stream pumps, `mcp::revalidate_attached`) narrows this to that credential.

    // 1. Session cookie. `validate_session` answers from the cache of the durable session
    //    store, whose generation it polls at most once per second (and distrusts past 30 s of
    //    failed polls, going to the store). A "no" that came from a store read that could not be
    //    completed never grants. What it means is the caller's choice (`UnreadableCookie`):
    //    `kRevokes` treats it as definitive; `kIndeterminate` lets the token headers answer and,
    //    if none does, reports that we do not know. The mode does not change this arm: there is
    //    no per-credential cache to bypass.
    const auto cookie = extract_session_cookie(req);
    if (cookie.size() > auth::kMaxSessionTokenLength) {
        // resolve_session hard-rejects an oversized cookie rather than falling through,
        // so a fresh request carrying one would 401. The stream must die for the same
        // reason, or the "lives iff a fresh request would authenticate" invariant is a
        // fiction.
        return R::kRevoked;
    }
    bool cookie_unreadable = false;
    if (!cookie.empty()) {
        if (auto session =
                auth_mgr_.validate_session(cookie, touch, &cookie_unreadable, &cookie_age)) {
            // A credential that now resolves to a DIFFERENT principal is a rebind, and
            // a rebind revokes the stream's authority: the stream carries the original
            // principal's messages and must not survive the change.
            if (session->username != expected_principal)
                return R::kRevoked;
            // Inside a request scope the cookie answers only if it is the credential the request
            // was authenticated with; otherwise the token headers may still hold that one.
            if (request_pin::admits(*session)) {
                if (resolved)
                    *resolved = std::move(session);
                if (!confirmation_age)
                    return R::kValid;
                *confirmation_age = cookie_age;
                return cookie_age > auth::kSessionConfirmationFreshness ? R::kValidStale
                                                                        : R::kValid;
            }
        }
        // Cookie present but dead — fall through to the token headers, exactly as
        // resolve_session does.
    }
    if (unread_cookie_age && cookie_unreadable)
        *unread_cookie_age = cookie_age;

    // 2. Authorization: Bearer <token>, then 3. X-Yuzu-Token — resolve_session's order.
    // Both are tried: a request may carry a dead Bearer and a live X-Yuzu-Token.
    std::array<std::string, 2> candidates{};
    if (const auto header = req.get_header_value("Authorization");
        header.size() > 7 && header.substr(0, 7) == "Bearer ") {
        candidates[0] = header.substr(7);
    }
    candidates[1] = req.get_header_value("X-Yuzu-Token");

    bool store_unavailable = false;
    for (const auto& raw : candidates) {
        if (raw.empty() || raw.size() > auth::kMaxApiTokenLength || !api_token_store_)
            continue;
        // Inside a pinned scope, a token other than the pinned one is skipped without a store
        // read: its lookup, failed or not, has no say in the answer.
        if (!request_pin::admits_token(api_token_store_->token_id_of(raw)))
            continue;
        const auto checked = api_token_store_->validate_token_checked(
            raw, reads_durable_row(mode) ? ApiTokenStore::TokenReadMode::kAuthoritative
                                         : ApiTokenStore::TokenReadMode::kCached);
        switch (checked.status) {
        case ApiTokenStore::TokenCheck::kValid:
            if (checked.token && checked.token->principal_id == expected_principal &&
                request_pin::admits_token(checked.token->token_id)) {
                // A live token row is NOT sufficient. synthesize_token_session applies two
                // further gates before it will mint a session, and the "a stream lives iff
                // a fresh request would still authenticate" invariant is only true if this
                // applies them too. Without them a DELETED OR REVOKED ENGINE PRINCIPAL kept
                // its live MCP stream indefinitely — every fresh request 401'd, while the
                // stream slid its own idle TTL forward on each tick and never expired.
                // Returned verbatim, including kValidStale (#2367): the engine
                // gate is the only staleness this function models today, and
                // flattening it to kValid here would undo the whole point of
                // the distinction. NOTE the token half above is NOT modelled
                // under kCached: `validate_token_checked` is served from its
                // own 60 s cache and reports a hit as plain kValid, so a
                // token-authenticated stream still carries the additive window
                // this closes for engine principals. Pre-existing; tracked as
                // #2447. Under kAuthoritative the token row was just read from
                // Postgres, so there is no cache residency to model.
                const auto state = engine_credential_state(*checked.token, mode);
                if (resolved && (state == R::kValid || state == R::kValidStale)) {
                    // The caller wants the session this token authenticates as. Built from the
                    // row just read, by the one synthesis a fresh request uses. A refusal here is
                    // an engine principal that went away, a store that stopped answering, or an
                    // administrator token revoked between the two reads: answered as
                    // indeterminate, and the next recheck reads the row again.
                    auto synthesized =
                        synthesize_token_session(*checked.token, /*count_role_cap=*/false);
                    if (!synthesized)
                        return R::kIndeterminate;
                    *resolved = std::move(synthesized);
                }
                return state;
            }
            break; // a valid token for SOMEONE ELSE is not authority for this stream
        case ApiTokenStore::TokenCheck::kUnavailable:
            // The store could not answer. That is NOT evidence of revocation — remember
            // it, but keep looking: another credential on the request may still say yes.
            store_unavailable = true;
            break;
        case ApiTokenStore::TokenCheck::kInvalid:
            break; // definitively not a credential — try the next one
        }
    }

    // Nothing on this request authenticates as the stream's principal. If the store was
    // unreachable while we looked, we genuinely do not KNOW — say so, and let the pump
    // ride out its bounded grace window rather than cutting every stream on the fleet
    // at the same instant (Decision 15(i), CH-4).
    const bool cookie_unknown =
        cookie_unreadable && unreadable_cookie == UnreadableCookie::kIndeterminate;
    if (cookie_unknown && confirmation_age)
        *confirmation_age = cookie_age;
    return (store_unavailable || cookie_unknown) ? R::kIndeterminate : R::kRevoked;
}

std::optional<auth::Session> AuthRoutes::require_auth(const httplib::Request& req,
                                                      httplib::Response& res) {
    // A stream recheck (#7815) hands the gate the session it already validated; see
    // AuditProbeScope. Only the one function that sets the marker can arm this branch.
    if (g_probe_scope && g_probe_scope->stream_recheck && g_probe_scope->injected_session) {
        if (!g_probe_scope->session)
            g_probe_scope->session = g_probe_scope->injected_session;
        return g_probe_scope->injected_session;
    }
    if (auto session = resolve_session(req)) {
        request_pin::note_gate_role(auth::effective_role(*session));
        if (g_probe_scope && !g_probe_scope->session)
            g_probe_scope->session = session; // the gate's own session; see AuditProbeScope
        return session;
    }

    if (session_unreadable(req)) {
        respond_session_unreadable(res);
        return std::nullopt;
    }
    res.status = 401;
    res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
    return std::nullopt;
}

bool AuthRoutes::session_unreadable(const httplib::Request& req) noexcept {
    return g_unreadable_session_request == &req;
}

bool AuthRoutes::require_admin(const httplib::Request& req, httplib::Response& res) {
    auto session = require_auth(req, res);
    if (!session)
        return false;

    // The decision lives in authz::admin_gate_verdict (admin_gate.hpp) so the
    // /settings gate and /api/me's can_access_settings share one copy. Service-
    // scoped and MCP tokens never reach admin routes whatever their creator's
    // role (docs/mcp-server.md, docs/auth-architecture.md #520); otherwise the
    // EFFECTIVE role counts, so an active JIT elevation is admin for its window.
    switch (authz::admin_gate_verdict(*session)) {
    case authz::AdminGate::Admit:
        return true;
    case authz::AdminGate::ServiceScoped:
        audit_log(req, "auth.admin_required", "denied", "", "",
                  "service-scoped token blocked from admin route");
        res.status = 403;
        // A4 unified envelope (#1470). require_admin gates a whole route, not a
        // single securable:operation, so no `permission` field is emitted; the
        // correlation_id ties the 403 to the auth.admin_required audit row.
        res.set_content(
            detail::a4_denial(res, 403, "service-scoped tokens cannot perform admin operations"),
            "application/json");
        return false;
    case authz::AdminGate::McpTier:
        audit_log(req, "auth.admin_required", "denied", "", "",
                  "MCP token blocked from admin route");
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "MCP tokens cannot perform admin operations"),
                        "application/json");
        return false;
    case authz::AdminGate::NotAdmin:
        break;
    }
    // SOC 2 CC7.2: every privileged-endpoint denial must surface in the audit
    // chain, not just the request log (governance PR4).
    audit_log(req, "auth.admin_required", "denied", "endpoint", req.path);
    res.status = 403;
    res.set_content(detail::a4_denial(res, 403, "admin role required"), "application/json");
    return false;
}

bool AuthRoutes::service_scope_admits(std::string_view securable_type,
                                      std::string_view operation) const {
    if (service_scope_global_safe_override_for_test_) {
        for (const auto& pair : *service_scope_global_safe_override_for_test_) {
            if (pair.securable_type == securable_type && pair.operation == operation)
                return true;
        }
        return false;
    }
    return authz::service_scope_global_safe(securable_type, operation);
}

bool AuthRoutes::has_permission(const httplib::Request& req, const std::string& securable_type,
                                const std::string& operation) {
    httplib::Response discarded; // require_permission writes its 403/503 here, never to the page
    return probe_permission(req, discarded, securable_type, operation);
}

bool AuthRoutes::probe_admin(const httplib::Request& req, httplib::Response& res) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    return require_admin(req, res);
}

bool AuthRoutes::probe_permission(const httplib::Request& req, httplib::Response& res,
                                  const std::string& securable_type,
                                  const std::string& operation) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    return require_permission(req, res, securable_type, operation);
}

bool AuthRoutes::probe_permission_unavailable_aware(const httplib::Request& req,
                                                    httplib::Response& res,
                                                    const std::string& securable_type,
                                                    const std::string& operation) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    return require_permission_impl(req, res, securable_type, operation,
                                   RbacDegradeMapping::UnavailableAs503);
}

AuthRoutes::TierProbe AuthRoutes::probe_permission_for_read_tier(const httplib::Request& req,
                                                                 const std::string& securable_type,
                                                                 const std::string& operation) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    probe.withhold_all = true; // #4654 R6: no audit row for any credential class; see the header
    httplib::Response discarded;
    if (require_permission_impl(req, discarded, securable_type, operation,
                                RbacDegradeMapping::UnavailableAs503))
        return TierProbe::kAllowed;
    // 503: the answer could not be completed: an RBAC read failed, the enforcement state could
    // not be confirmed, or the account's role could not be read. 401: the probe's OWN session
    // lookup (`require_auth`, a second
    // lookup after the route's) found no session: a SessionStore degrade or a session or token
    // that expired between the two. Every caller of this probe has ALREADY authenticated, so a 401
    // here means "could not confirm", not "lacks the permission"; reading it as kDenied would send
    // an `Approval:Read` holder to owner mode or an approver to reduced rows (#4654 adb-1).
    // 403 (including the MCP tier belt and service-scope default-deny) is the definitive refusal.
    return (discarded.status == 503 || discarded.status == 401) ? TierProbe::kUnavailable
                                                                 : TierProbe::kDenied;
}

void AuthRoutes::respond_rbac_unavailable(const httplib::Request& req, httplib::Response& res,
                                          const std::string& securable_type,
                                          const std::string& operation, const char* who) {
    audit_log(req, "auth.permission_required", "denied", "", "",
              std::string(who) + " denied: RBAC unavailable resolving " + securable_type + ":" +
                  operation);
    res.status = 503;
    // A transient store outage is retryable, and no `.permission`: granting it does not fix an
    // outage, so naming it would advertise a self-remediation that cannot work.
    res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                      detail::A4ErrorOpts{.retry_after_ms = 5000}),
                    "application/json");
}

ListReadGate AuthRoutes::require_global_list_read(const httplib::Request& req,
                                                  httplib::Response& res,
                                                  const std::string& securable_type,
                                                  const std::string& operation) {
    auto gate = require_list_read(req, res, securable_type, operation);
    if (!gate.admitted || !gate.scope)
        return gate;
    const std::string perm = securable_type + ":" + operation;
    audit_log(req, "auth.permission_required", "denied", "", "",
              "management-group-scoped grant cannot read the unscoped list " + perm);
    const std::string hint = "this list is not agent-scoped: a management-group-scoped " + perm +
                             " grant is not enough, it needs a global grant";
    res.status = 403;
    res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                      detail::A4ErrorOpts{.remediation = hint, .permission = perm}),
                    "application/json");
    gate.admitted = false;
    gate.scope.reset();
    return gate;
}

ListReadGate AuthRoutes::probe_global_list_read(const httplib::Request& req,
                                                httplib::Response& res,
                                                const std::string& securable_type,
                                                const std::string& operation) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    return require_global_list_read(req, res, securable_type, operation);
}

std::expected<authz::ListAuthority, authz::GateFailure>
AuthRoutes::probe_fleet_read(const httplib::Request& req, httplib::Response& res,
                             const std::string& securable_type, const std::string& operation) {
    AuditProbeScope probe; // not const: require_auth records the gate's session into it
    return require_fleet_read(req, res, securable_type, operation);
}

std::expected<authz::ListAuthority, authz::GateFailure>
AuthRoutes::fleet_read_for_stream_recheck(const httplib::Request& req, httplib::Response& res,
                                          const auth::Session& session,
                                          const std::string& securable_type,
                                          const std::string& operation) {
    AuditProbeScope probe; // restores the enclosing scope on every exit, including a throw
    probe.injected_session = session;
    probe.stream_recheck = true; // the ONLY place this marker is set; see AuditProbeScope
    return require_fleet_read(req, res, securable_type, operation);
}

StreamAuthority AuthRoutes::stream_authority(const httplib::Request& req,
                                             const std::string& expected_principal,
                                             const std::string& securable_type,
                                             const std::string& operation) {
    try {
        const stream_revalidate::ScopeTarget target{securable_type, operation};
        auto answers = stream_authorities(req, expected_principal, {&target, 1}, {});
        return std::move(answers.front());
    } catch (...) {
        spdlog::warn("stream_authority: recheck could not allocate its answer");
    }
    return {}; // indeterminate credential, Degraded scope
}

std::vector<StreamAuthority>
AuthRoutes::stream_authorities(const httplib::Request& req, const std::string& expected_principal,
                               std::span<const stream_revalidate::ScopeTarget> targets,
                               const std::function<bool()>& stop) {
    // Defaults: indeterminate credential, Degraded scope.
    std::vector<StreamAuthority> answers(targets.size());
    std::optional<auth::Session> session;
    auth::CredentialCheck credential = auth::CredentialCheck::kIndeterminate;
    std::chrono::milliseconds confirmation_age{0};
    std::optional<std::chrono::milliseconds> unread_cookie_age;
    try {
        credential = stream_credential_core(
            req, expected_principal, auth::CredentialReadMode::kAuthoritative,
            auth::SessionTouch::kNone, UnreadableCookie::kIndeterminate, &session,
            &confirmation_age, &unread_cookie_age);
        if (after_stream_credential_read_for_test_)
            after_stream_credential_read_for_test_();
        // Here, not in the loop below: building it allocates, and a throw must read as unknown.
        if (session) {
            const auto id = stream_attach::credential_id(*session);
            for (auto& answer : answers)
                answer.credential_id = id;
        }
    } catch (const std::exception& e) {
        spdlog::warn("stream_authority: recheck threw ({})", e.what());
        for (auto& answer : answers)
            answer.credential_id.clear();
        return answers;
    } catch (...) {
        spdlog::warn("stream_authority: recheck threw (unknown exception)");
        for (auto& answer : answers)
            answer.credential_id.clear();
        return answers;
    }
    const bool valid = credential == auth::CredentialCheck::kValid ||
                       credential == auth::CredentialCheck::kValidStale;
    for (std::size_t i = 0; i < targets.size(); ++i) {
        auto& out = answers[i];
        out.credential = credential;
        out.confirmation_age = confirmation_age;
        out.unread_cookie_age = unread_cookie_age;
        if (credential == auth::CredentialCheck::kRevoked) {
            out.scope = std::unexpected(authz::GateFailure::Unauthenticated);
            continue;
        }
        // Unreadable, or a verdict this function does not interpret: no session to ask the gate
        // about, so the scope stays Degraded and the consumer rides its grace.
        if (!valid || !session)
            continue;
        try {
            if (i == 0 || !stop || !stop())
                read_stream_scope(req, *session, targets[i], out);
        } catch (const std::exception& e) {
            spdlog::warn("stream_authority: scope read threw ({})", e.what());
            out.scope = std::unexpected(authz::GateFailure::Degraded);
            out.narrowed_on_stale_view = false;
        } catch (...) {
            spdlog::warn("stream_authority: scope read threw (unknown exception)");
            out.scope = std::unexpected(authz::GateFailure::Degraded);
            out.narrowed_on_stale_view = false;
        }
    }
    return answers;
}

void AuthRoutes::read_stream_scope(const httplib::Request& req, const auth::Session& session,
                                   const stream_revalidate::ScopeTarget& target,
                                   StreamAuthority& out) {
    // With enforcement off, a view this replica cannot refresh within its bound reads as
    // degraded, and the gate then skips the legacy-open arm: a grant-less caller is
    // refused, or narrowed, although nothing changed. Such an answer becomes Degraded and
    // the stream rides its grace (the exception recorded at RbacEnforcementLabel in
    // rbac_store.hpp). The label is sampled before AND after the gate, so a view that goes
    // stale or recovers while the gate reads is still seen; one that does both inside
    // that call is not.
    const auto view_degraded = [this] {
        return rbac_store_ && rbac_store_->is_open() &&
               rbac_enforcement_label(rbac_store_) == RbacEnforcementLabel::kDegraded;
    };
    const bool stale_before = view_degraded();
    if (before_recheck_gate_for_test_)
        before_recheck_gate_for_test_();
    httplib::Response scratch; // the gate's 401/403/503 body goes nowhere
    auto gate =
        fleet_read_for_stream_recheck(req, scratch, session, target.securable, target.operation);
    if (after_recheck_gate_for_test_)
        after_recheck_gate_for_test_();
    const bool stale_after = view_degraded();
    if (gate)
        out.scope = std::move(*gate).visible_for_query();
    else
        out.scope = std::unexpected(gate.error());
    if ((stale_before || stale_after) && authz::stale_view_unreliable(out.scope)) {
        // A refusal is unreadable. A narrowed admit is kept and marked: only the watch knows
        // whether it is the scope the stream already holds.
        if (out.scope)
            out.narrowed_on_stale_view = true;
        else
            out.scope = std::unexpected(authz::GateFailure::Degraded);
    }
}

bool AuthRoutes::require_permission(const httplib::Request& req, httplib::Response& res,
                                    const std::string& securable_type,
                                    const std::string& operation) {
    // Every route keeps ADR-0041's documented answer: an RBAC read that could not be completed
    // is a 403 (deny-on-degrade). Only the callers of probe_permission_unavailable_aware (the
    // Forensics-tier resolver, the software collection settings per-group routes) and of
    // probe_permission_for_read_tier (the approval read tier and owner admission, the outbound
    // request read scope) opt into the 503 mapping.
    return require_permission_impl(req, res, securable_type, operation,
                                   RbacDegradeMapping::DenyAs403);
}

bool AuthRoutes::require_permission_impl(const httplib::Request& req, httplib::Response& res,
                                         const std::string& securable_type,
                                         const std::string& operation,
                                         RbacDegradeMapping degrade) {
    auto session = require_auth(req, res);
    if (!session)
        return false;

    // JIT admin elevation: an active elevation grants full admin for its window,
    // so it satisfies any securable:operation (mirrors require_admin gating on
    // effective_role). Only interactive cookie sessions can be elevated —
    // elevate_session never runs for MCP/service-scoped tokens (which are
    // synthesized per-request and carry no elevated_until), so this short-circuit
    // cannot be reached by them today. Auditing is on the elevation lifecycle
    // (role.elevation.granted/expired), not per privileged action.
    //
    // Defense-in-depth (#2298 PR 3): the `token_scope_service.empty()` guard
    // is currently redundant with the invariant above, not load-bearing — kept
    // so this short-circuit can never be the thing that lets a service-scoped
    // token bypass the default-deny flip below, if that invariant ever
    // changes. Do NOT read its presence as evidence elevation is reachable
    // for service tokens today; it is not.
    if (auth::is_elevated(*session) && session->token_scope_service.empty())
        return true;

    // Engine principals have NO legacy or service-scoped authority — their only
    // authority is an explicit RBAC assignment (design §4.2 default-deny). The
    // pre-RBAC legacy fallback below would otherwise hand an engine credential
    // fleet-wide Read the moment RBAC is off (the default). Resolve engine
    // sessions here, RBAC-only, or deny.
    if (session->is_engine()) {
        if (!rbac_store_ || !rbac_store_->is_open()) {
            // Cannot evaluate authority — fail closed, 503.
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "engine principal denied: RBAC store unavailable");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.permission = securable_type + ":" +
                                                                        operation}),
                            "application/json");
            return false;
        }
        // The engine decision is `engine_grant_checked`, the same chokepoint the list-read and
        // fleet-read engine gates use. It reads the grant whenever the cached enforcement flag
        // is on, whether or not the view is fresh; a view proven fresh with the flag off admits
        // nothing; a stale view with the flag off, whose enforcement state cannot be confirmed,
        // is refused without reading a grant, because RBAC may be genuinely off and an engine
        // has no legacy fallback to land on. Engine
        // authority stays RBAC-only: an engine is admitted solely through that check, never
        // through a legacy or service-scoped path. `engine_unavailable` is set when the answer
        // could not be completed (a failed grant read or an unconfirmed state), so the opt-in
        // retryable answer surfaces; the default stays 403.
        bool engine_unavailable = false;
        bool engine_admitted = false;
        {
            const auto checked =
                engine_grant_checked(rbac_store_, session->username, securable_type, operation);
            engine_unavailable = !checked && degrade == RbacDegradeMapping::UnavailableAs503;
            engine_admitted = checked.value_or(false);
        }
        if (!engine_admitted) {
            if (engine_unavailable) {
                // Opt-in only: still refused, but as the retryable outage it is, not as a
                // definitive missing grant. The default stays 403.
                respond_rbac_unavailable(req, res, securable_type, operation, "engine principal");
                return false;
            }
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "engine principal denied " + securable_type + ":" + operation);
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return false;
        }
        // Belt-and-braces (#2298 PR 3): engine-token mint already rejects a
        // non-empty `scope_service` (`api_token_store.cpp::validate_engine_mint`),
        // so this guards a corrupted/constraint-bypassed row only, not a live
        // path. An engine session's own direct RBAC grant is a DIFFERENT
        // authority than ITServiceOwner and is not exempt from the same
        // default-deny consult the service branch applies below — a
        // corrupted row must not use the engine branch as a side door around
        // the seeded-empty allow-list.
        if (!session->token_scope_service.empty() &&
            !service_scope_admits(securable_type, operation)) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "engine principal denied: corrupted scope_service on engine session "
                      "blocked by service-scope default-deny");
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            // No `.permission` field: holding `perm` alone would not admit
            // this session (compile-time-empty allow-list — routed-concern
            // "MUST NOT name a permission that wouldn't actually admit").
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm),
                            "application/json");
            return false;
        }
        return true;
    }

    // MCP-tier tokens: enforce the tier policy (readonly/operator/supervised) then
    // fall through to the standard RBAC/role check using the creator's actual role.
    // The tier is the primary MCP access control boundary; RBAC is a secondary layer.
    // Tier enforcement applies on all transports (MCP JSON-RPC and REST API) so
    // a token cannot bypass the tier by switching endpoints. Extracted to
    // `require_tier_policy` (#5047) so a non-RBAC-gated route (e.g. the
    // result-set write routes, owner-scoped only) can apply the SAME belt.
    // true: this path is RBAC-gated (the caller reached here via
    // require_permission), so holding securable_type:operation WOULD admit
    // the caller -- naming it in a denial is accurate, not a false claim.
    if (!require_tier_policy(req, res, *session, securable_type, operation,
                             /*actionable_permission=*/true))
        return false;

    // Service-scoped tokens (PR 3 — the flip, #2298 durable fix): ITServiceOwner
    // remains the AUTHORITY CEILING (a service token can never exceed what that
    // role grants), but no longer the sole gate. A pair also has to clear the
    // seeded-EMPTY `kServiceScopeGlobalSafe` allow-list to be exercised
    // fleet-wide/unconfined — everything else 403s by default now, inverting
    // the old "ITServiceOwner holds it -> admit" shape. This closes the ~100
    // instances where that admit reached fleet-wide data with no per-agent
    // narrowing at all (`docs/adr/1006-service-scope-default-deny.md`). A
    // route that legitimately needs to serve service tokens migrates onto
    // `require_fleet_read`/`confine_agent_target` (Phase 2, metric-prioritized
    // below) instead of growing this allow-list. A pair that clears both must still be held,
    // fleet-wide, by an active minting account (`authz::service_minter_check`).
    if (!session->token_scope_service.empty()) {
        const std::string perm = securable_type + ":" + operation;
        // #1717: gate on `rbac_enforcement_in_effect`, not raw
        // `is_rbac_enabled()` (same standardization as the legacy branch
        // below and `require_scoped_permission`'s service branch). A null
        // store or a genuinely-disabled one still denies here; a degraded
        // view (open, but a stale cached "disabled" that never observed a
        // real toggle) is treated as still-enforced and falls through to
        // fail closed via `authz::service_ceiling_check` on that same handle
        // instead — deny-on-degrade either way, just a more accurate reason.
        if (!rbac_store_ || !rbac_enforcement_in_effect(rbac_store_)) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "service-scoped token blocked: RBAC not enabled");
            res.status = 403;
            // No `.permission`: granting `perm` does not fix "RBAC disabled".
            res.set_content(detail::a4_denial(res, 403,
                                              "service-scoped tokens require RBAC to be enabled"),
                            "application/json");
            return false;
        }
        // Shared ceiling helper (authz::service_ceiling_check). Unlike require_scoped_permission
        // and require_fleet_read, this gate does NOT answer a Degraded verdict (a failed read)
        // with a retryable 503 up front: the allow-list check below refuses every pair today
        // (kServiceScopeGlobalSafe is empty), so a retry hint here would advertise a recovery that
        // cannot happen. A Degraded read therefore continues to that allow-list check and is
        // answered by its definitive default-deny 403 with the same status, body and metrics as
        // for a healthy read; only the audit detail differs, by a trailing marker. A definitive
        // Deny keeps its own 403 (and audit text) before the allow-list.
        const auto ceiling = authz::service_ceiling_check(*rbac_store_, securable_type, operation);
        const bool ceiling_degraded = ceiling.verdict == authz::CeilingVerdict::Degraded;
        // Everything that is not an explicit Admit is refused: a Deny verdict, and any
        // out-of-range value, which must never fall through to the admit. A Degraded verdict is
        // the one exception that continues (see above); it can only leave this function as a
        // refusal through the allow-list check or the guard after it.
        if (!ceiling_degraded && ceiling.verdict != authz::CeilingVerdict::Admit) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "service-scoped token blocked: lacks ITServiceOwner permission");
            res.status = 403;
            // Post-flip, an ITServiceOwner grant is necessary but no longer
            // sufficient (the allow-list check below still applies) — the
            // message says so and `.permission` is omitted rather than
            // implying this single grant would admit the caller.
            std::string msg = "service-scoped token does not grant " + perm +
                              " (requires ITServiceOwner AND an explicit service-scope "
                              "allow-list entry)";
            res.set_content(detail::a4_denial(res, 403, msg), "application/json");
            return false;
        }
        if (!service_scope_admits(securable_type, operation)) {
            // The marker is audit-only: a Degraded ceiling read is answered by this same 403
            // (status, body and metrics unchanged), so without it an outage would be
            // indistinguishable from a healthy default-deny in the audit row. The text before
            // the marker is the healthy row's detail, byte for byte.
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "service-scoped token blocked: default-deny (" + perm +
                          " not on the service-scope global-safe allow-list)" +
                          (ceiling_degraded ? "; ceiling read degraded" : ""));
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_service_scope_default_denied_total",
                           {{"permission", perm},
                            {"path_class", std::string(resolve_body_cap(req.method, req.path)
                                                            .path_class)}})
                    .increment();
            }
            res.status = 403;
            // No `.permission`: the allow-list is compile-time-empty, so no
            // RBAC grant admits this caller (routed-concern MUST — a blanket
            // deny must not name a permission that wouldn't actually admit).
            std::string msg = "service-scoped token does not grant " + perm +
                              " (not on the service-scope global-safe allow-list; this route "
                              "needs an explicit confined path via require_fleet_read/"
                              "confine_agent_target)";
            res.set_content(detail::a4_denial(res, 403, msg), "application/json");
            return false;
        }
        // Safety net, unreachable in production: the allow-list above is empty, so nothing gets
        // past it. It exists so that a future populated allow-list can never admit on a failed
        // ceiling read; test_authz_gates.cpp pins it through the allow-list's test override.
        // Reaching here with a Degraded verdict means the allow-list alone would have admitted
        // the request; refuse it as the retryable outage it is.
        if (ceiling_degraded) {
            respond_ceiling_degraded(req, res, "auth.permission_required",
                                     "service-scoped token blocked: RBAC read degraded "
                                     "resolving the ITServiceOwner ceiling",
                                     ceiling);
            return false;
        }
        // The minting account bounds this admit too, in the fleet-wide form (there is no
        // device here). Unreachable in production for the same reason as the guard above.
        const auto minter = authz::service_minter_check(auth_mgr_, scim_store_, *rbac_store_,
                                                        mgmt_group_store_, session->username,
                                                        securable_type, operation, /*agent_id=*/"");
        if (minter.verdict != authz::MinterVerdict::Admit) {
            refuse_service_minter(req, res, "auth.permission_required", "", "", perm, minter,
                                  authz::MinterRefusalForm::kAllowList, session->api_token_id);
            return false;
        }
        return true;
    }

    // #1717 (ADR-0017 ship-now HIGH): gate on `rbac_enforcement_in_effect`, NOT
    // raw `is_rbac_enabled`. A corrupt/load-failed rbac.db (`is_open()==false`)
    // then ENTERS this branch and fails CLOSED via `check_permission` on the dead
    // handle (`db_==nullptr` → false → 403), instead of skipping RBAC and falling
    // through to the legacy Read-allow below — a full-fleet fail-OPEN disclosure to
    // any authenticated principal. Behaviour-neutral for fresh installs (open db +
    // enabled=false → `rbac_enforcement_in_effect` false → legacy preserved) and for
    // a wholly unwired store (`rbac_store_==nullptr` → short-circuits to legacy).
    // This is the SAME predicate the ADR-0017 per-row scope filters key on, so the
    // gate and the filter can never disagree on a corrupt store.
    //
    // The branch is chosen from ONE read of the label: `rbac_enforcement_in_effect` is
    // `label != kDisabled`, so the branch is the one that predicate gives, for every caller.
    // The label does nothing else here.
    const RbacEnforcementLabel enforcement = rbac_enforcement_label(rbac_store_);
    if (rbac_store_ && enforcement != RbacEnforcementLabel::kDisabled) {
        const bool opt_in = degrade == RbacDegradeMapping::UnavailableAs503;
        // Opt-in only: a missing grant in `require_permission_impl` is definitive only when the
        // stored RBAC setting, read in the same statement as the grant
        // (`RbacStore::check_permission_confirmed`), is on. A setting that is off, missing or
        // unreadable is the retryable answer, never a refusal. The default mapping reads
        // the permission with `check_permission_checked`.
        const auto checked = opt_in ? rbac_store_->check_permission_confirmed(
                                          session->username, securable_type, operation)
                                    : rbac_store_->check_permission_checked(
                                          session->username, securable_type, operation);
        if (!checked && opt_in) {
            // A read that could not be completed is a retryable outage, not a missing grant,
            // and so is a "no grant" the enforcement state does not support. Every other route
            // takes the 403 below.
            respond_rbac_unavailable(req, res, securable_type, operation,
                                     std::string_view{checked.error()} ==
                                             kRbacErrEnforcementUnconfirmed
                                         ? "RBAC enforcement unconfirmed"
                                         : "RBAC");
            return false;
        }
        if (!checked.value_or(false)) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "RBAC denied " + securable_type + ":" + operation);
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return false;
        }
        return true;
    }

    // Legacy fallback: write/delete/execute/approve require admin (effective_role
    // so an elevation still satisfies it as defense-in-depth, though the
    // is_elevated short-circuit above already returned for elevated sessions).
    // #2376 topology floor: a handful of Reads are authorization TOPOLOGY
    // itself (access-review export, RBAC role graph, engine-principal grant
    // graph) and must not fall through the generic "Read is always allowed"
    // legacy rule below — see authz_topology_floor.hpp for the rationale and
    // why the set is fixed, not configurable.
    //
    // NOTE: an MCP-tier token that reaches this point carries its CREATOR's
    // real legacy role (see the mcp_tier branch above / require_auth) —
    // so an admin's MCP token passes the floor here and a non-admin's does
    // not. That is intended, not a gap to "fix".
    const bool floored = topology_floor_applies(securable_type, operation);
    // #2963: a pair on the legacy self-service allowlist (currently just
    // ApiToken:Rotate) skips the admin-role requirement here — never the
    // floor, which stays checked unconditionally above/independently of
    // this. See legacy_self_service_allow.hpp for why this is safe (the
    // downstream store enforces ownership; this gate only decides "may
    // attempt").
    const bool self_service_exempt =
        !floored && legacy_self_service_allow(securable_type, operation);
    if ((operation != "Read" || floored) && !self_service_exempt &&
        auth::effective_role(*session) != auth::Role::admin) {
        if (degrade == RbacDegradeMapping::UnavailableAs503 && session->role_unread) {
            // Opt-in only. The admin role this refusal is for could not be read (the session
            // holds the user floor because the account's role read failed), so the refusal is
            // the retryable outage it is, not a definitive "not an administrator".
            respond_rbac_unavailable(req, res, securable_type, operation, "account role unread");
            return false;
        }
        const std::string reason =
            (floored ? std::string("topology floor: non-admin role denied ")
                     : std::string("non-admin role denied ")) +
            securable_type + ":" + operation +
            (session->mcp_tier.empty() ? "" : " (mcp_tier=" + session->mcp_tier + ")");
        audit_log(req, "auth.permission_required", "denied", "", "", reason);
        if (floored) {
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_topology_floor_denied_total",
                           {{"permission", securable_type + ":" + operation}})
                    .increment();
            }
        }
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "admin role required",
                                          detail::A4ErrorOpts{.permission = securable_type + ":" +
                                                                    operation}),
                        "application/json");
        return false;
    }
    return true;
}

bool AuthRoutes::require_tier_policy(const httplib::Request& req, httplib::Response& res,
                                     const auth::Session& session,
                                     const std::string& securable_type,
                                     const std::string& operation,
                                     bool actionable_permission) {
    if (session.mcp_tier.empty())
        return true; // Not an MCP token — nothing this belt enforces (#4309).

    if (!mcp::tier_allows(session.mcp_tier, securable_type, operation)) {
        audit_log(req, "auth.permission_required", "denied", "", "",
                  "MCP token tier '" + session.mcp_tier + "' does not allow " + securable_type +
                      ":" + operation);
        res.status = 403;
        // A4 unified envelope (#1470) — the kPermissionDenied specialisation
        // names the missing grant in the structured `permission` field, but
        // ONLY when holding it would actually admit the caller (clause 5,
        // docs/auth-architecture.md) — a gate-less caller (actionable_permission
        // == false) gets the message without the field, since no RBAC grant
        // here would self-remediate the denial. That caller instead gets a
        // `.remediation` string naming the actual fix (a higher MCP tier),
        // so the response isn't just "not X" with no next step (#5047
        // governance fix round — an integration hitting this cold otherwise
        // has nothing but the bare label to go on).
        const std::string perm = securable_type + ":" + operation;
        // Named local, not a temporary embedded in the initializer below —
        // same reasoning as `perm` itself: its lifetime must cover the
        // synchronous `a4_denial` call this same statement makes.
        const std::string gateless_remediation =
            "this operation requires a higher MCP token tier; " + perm +
            " is a tier-bucketing label here, not an RBAC grant, and cannot be requested or "
            "self-remediated";
        res.set_content(
            detail::a4_denial(
                res, 403, "MCP token tier does not allow " + perm,
                actionable_permission
                    ? detail::A4ErrorOpts{.permission = perm}
                    : detail::A4ErrorOpts{.remediation = gateless_remediation}),
            "application/json");
        return false;
    }
    // Approval-gated operations (supervised tier on destructive ops).
    // On the MCP JSON-RPC transport (`/mcp/v1/`) the C8 gate in mcp_server.cpp
    // is the AUTHORITATIVE approval gate: it mints a ticket, and on a recall
    // it verifies + consumes a valid approval before the per-tool handler
    // ever calls this function (#289 ticket-then-recall). Re-denying here
    // would break that recall (consume-then-deny) — so skip it on the MCP
    // endpoint. Keep the denial for EVERY OTHER transport: a REST route hit
    // by an MCP token must not bypass the ticket flow (#520).
    if (req.path != "/mcp/v1/" && mcp::requires_approval(session.mcp_tier, securable_type, operation)) {
        audit_log(req, "auth.approval_required", "denied", "", "",
                  "MCP token tier '" + session.mcp_tier + "' requires approval for " +
                      securable_type + ":" + operation + " on a non-MCP transport");
        res.status = 403;
        const std::string perm = securable_type + ":" + operation;
        // Same clause-5 rule as the tier_allows() denial above — omit
        // `.permission` for a gate-less caller (actionable_permission ==
        // false), keep `.remediation` unconditionally (it correctly steers to
        // the ticket-then-recall flow regardless of whether an RBAC grant
        // would separately admit the caller).
        // Named local: the A4 options hold views, so the text must outlive the a4_denial call.
        const std::string remediation =
            approval_gated_remediation(securable_type, operation, req.path,
                                       approval_gated_tools_fn_);
        res.set_content(
            detail::a4_denial(
                res, 403, "operation requires approval for this MCP tier on this transport",
                detail::A4ErrorOpts{.remediation = remediation,
                            .permission = actionable_permission ? std::string_view(perm)
                                                                : std::string_view{}}),
            "application/json");
        return false;
    }
    return true;
}

TierPolicyFn AuthRoutes::gateless_tier_policy_fn() {
    return [this](const httplib::Request& req, httplib::Response& res,
                  const auth::Session& session, const std::string& securable_type,
                  const std::string& operation) -> bool {
        return require_tier_policy(req, res, session, securable_type, operation,
                                   /*actionable_permission=*/false);
    };
}

ScopedGateOutcome AuthRoutes::require_scoped_permission_outcome(const httplib::Request& req,
                                                                httplib::Response& res,
                                                                const std::string& securable_type,
                                                                const std::string& operation,
                                                                const std::string& agent_id) {
    auto session = require_auth(req, res);
    if (!session)
        return ScopedGateOutcome::Unauthenticated;

    // JIT admin elevation grants full admin (across all management groups) for
    // its window — cookie-session-only, so unreachable by MCP/service tokens.
    //
    // Defense-in-depth (#2298 PR 3, mirrors require_permission's identical
    // guard above): the `token_scope_service.empty()` check is currently
    // redundant with that same cookie-session-only invariant, not
    // load-bearing — kept so this short-circuit can never be the thing that
    // lets a service-scoped token bypass the default-deny flip below, if
    // that invariant ever changes. Do NOT read its presence as evidence
    // elevation is reachable for service tokens today; it is not.
    if (auth::is_elevated(*session) && session->token_scope_service.empty())
        return ScopedGateOutcome::Admitted;

    // Engine principals have NO legacy or service-scoped authority — their only
    // authority is an explicit RBAC assignment (design §4.2 default-deny). The
    // pre-RBAC legacy fallback below would otherwise hand an engine credential
    // fleet-wide Read the moment RBAC is off (the default). Resolve engine
    // sessions here, RBAC-only, or deny.
    if (session->is_engine()) {
        if (!rbac_store_ || !rbac_store_->is_open()) {
            // Cannot evaluate authority — fail closed, 503.
            audit_log(req, "auth.scoped_permission_required", "denied", agent_id,
                      "engine principal denied: RBAC store unavailable");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.permission = securable_type + ":" +
                                                                        operation}),
                            "application/json");
            return ScopedGateOutcome::Unavailable;
        }
        if (!rbac_store_->is_rbac_enabled() ||
            !rbac_store_->check_scoped_permission(session->username, securable_type, operation,
                                                  agent_id, mgmt_group_store_)) {
            audit_log(req, "auth.scoped_permission_required", "denied", agent_id,
                      "engine principal denied " + securable_type + ":" + operation);
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        // Belt-and-braces (#2298 PR 3, mirrors require_permission's identical
        // guard): engine-token mint already rejects a non-empty
        // `scope_service` (`api_token_store.cpp::validate_engine_mint`), so
        // this guards a corrupted/constraint-bypassed row only, not a live
        // path — fjarvis (PR review) found this sibling function had the
        // guard applied to only one of the two engine branches. A corrupted
        // row must not use the engine branch as a side door around the
        // seeded-empty allow-list.
        if (!session->token_scope_service.empty() &&
            !service_scope_admits(securable_type, operation)) {
            audit_log(req, "auth.scoped_permission_required", "denied", agent_id,
                      "engine principal denied: corrupted scope_service on engine session "
                      "blocked by service-scope default-deny");
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            // No `.permission` field: holding `perm` alone would not admit
            // this session (compile-time-empty allow-list — routed-concern
            // "MUST NOT name a permission that wouldn't actually admit").
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        return ScopedGateOutcome::Admitted;
    }

    // MCP-tier tokens: enforce the tier policy then fall through to the standard
    // RBAC/role check using the creator's actual role. Approval-gated operations
    // on a non-MCP transport are denied here; on `/mcp/v1/` the ticket-then-recall
    // flow in mcp_server.cpp is the authoritative approval gate (see guard below,
    // #289/#520).
    if (!session->mcp_tier.empty()) {
        const std::string perm = securable_type + ":" + operation;
        if (!mcp::tier_allows(session->mcp_tier, securable_type, operation)) {
            audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                      "MCP token tier '" + session->mcp_tier + "' does not allow " +
                          securable_type + ":" + operation);
            res.status = 403;
            res.set_content(detail::a4_denial(res, 403, "MCP token tier does not allow " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        // On the MCP JSON-RPC transport (`/mcp/v1/`) the C8 gate in
        // mcp_server.cpp is the authoritative approval gate (ticket-then-recall,
        // #289) — skip the denial there so a recall isn't consume-then-denied.
        // Enforced on every other transport so a REST route hit by an MCP token
        // cannot bypass the ticket flow (#520). NOTE (updated K-06/CDX-R4-09):
        // the MCP set_tag/delete_tag write tools NOW route through
        // require_scoped_permission (mcp_server.cpp), so this `req.path !=
        // "/mcp/v1/"` skip is LOAD-BEARING for them — it is what keeps an
        // approval-gated tag delete on the MCP transport from being
        // consume-then-denied. Do not remove it as "dead defense-in-depth".
        // Mirrors require_permission exactly (gov: architect/consistency/security).
        if (req.path != "/mcp/v1/" &&
            mcp::requires_approval(session->mcp_tier, securable_type, operation)) {
            audit_log(req, "auth.approval_required", "denied", "", "",
                      "MCP token tier '" + session->mcp_tier + "' requires approval for " +
                          securable_type + ":" + operation + " on a non-MCP transport");
            res.status = 403;
            const std::string remediation =
                approval_gated_remediation(securable_type, operation, req.path,
                                       approval_gated_tools_fn_);
            res.set_content(
                detail::a4_denial(
                    res, 403,
                    "operation requires approval for this MCP tier on this transport",
                    detail::A4ErrorOpts{.remediation = remediation, .permission = perm}),
                "application/json");
            return ScopedGateOutcome::Denied;
        }
    }

    // Service-scoped tokens: verify that the ITServiceOwner role grants the required
    // permission, that the target agent belongs to the token's service, and that the minting
    // account is active and holds the permission for this agent.
    if (!session->token_scope_service.empty()) {
        const std::string perm = securable_type + ":" + operation;
        // #1717: gate on `rbac_enforcement_in_effect`, not raw
        // `is_rbac_enabled()` — same standardization as `require_permission`'s
        // service branch (#2298 PR 3), so a degraded/stale-cached store
        // reads identically on both functions instead of diverging.
        if (!rbac_store_ || !rbac_enforcement_in_effect(rbac_store_)) {
            audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                      "service-scoped token blocked: RBAC not enabled");
            res.status = 403;
            // No `.permission`: granting `perm` does not fix "RBAC disabled".
            res.set_content(detail::a4_denial(res, 403,
                                              "service-scoped tokens require RBAC to be enabled"),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        // Check that the ITServiceOwner role grants this permission type
        // Shared ceiling helper (authz::service_ceiling_check). A Degraded verdict (a failed
        // read) is a retryable 503 through the shared respond_ceiling_degraded, the same as
        // require_fleet_read: an outage is not a missing grant. Still fail CLOSED (the request
        // is refused). Only a definitive Deny is the 403 below.
        const auto ceiling = authz::service_ceiling_check(*rbac_store_, securable_type, operation);
        if (ceiling.verdict == authz::CeilingVerdict::Degraded) {
            respond_ceiling_degraded(req, res, "auth.scoped_permission_required",
                                     "service-scoped token blocked: RBAC read degraded "
                                     "resolving the ITServiceOwner ceiling",
                                     ceiling);
            return ScopedGateOutcome::Unavailable;
        }
        // Everything that is not an explicit Admit is refused: a Deny verdict, and any
        // out-of-range value, which must never fall through to the admit.
        if (ceiling.verdict != authz::CeilingVerdict::Admit) {
            audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                      "service-scoped token blocked: lacks ITServiceOwner permission");
            res.status = 403;
            // Post-flip, an ITServiceOwner grant is necessary but no longer
            // sufficient (the target agent's service tag must still match
            // below) — omit `.permission` rather than imply this single
            // grant would admit the caller.
            std::string msg = "service-scoped token does not grant " + perm +
                              " (requires ITServiceOwner AND the target agent's service tag "
                              "to match the token's scope)";
            res.set_content(detail::a4_denial(res, 403, msg), "application/json");
            return ScopedGateOutcome::Denied;
        }
        // Verify the target agent's service tag matches the token's scope
        if (!tag_store_) {
            audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                      "service-scoped token blocked: tag store unavailable");
            res.status = 503;
            // Transient store outage → retryable; no permission field on a 503.
            res.set_content(detail::a4_denial(res, 503, "tag store unavailable, cannot verify scope",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return ScopedGateOutcome::Unavailable;
        }
        // #2298 PR 3 (§3b): an empty agent_id used to skip the ONLY
        // comparison that could deny and fall through to an unconditional
        // `return true` below — the exact "allow everything" degenerate
        // `confine_agent_target` (authz_gates.cpp) was built to not repeat
        // (#2437/#2500 omitted-vs-empty rule: an empty agent_id is a caller
        // bug, never "no target to check"). Verified during planning: every
        // one of this function's ~18 call sites already guards
        // `agent_id.empty()` before reaching it, so this bug was latent, not
        // live — this 400 closes the function's own degenerate shape without
        // an admit->deny regression on any real caller. Checked FIRST, before
        // any tag-store access, so a caller bug never reaches the (unrelated)
        // degraded-store handling below.
        if (agent_id.empty()) {
            audit_log(req, "auth.scoped_permission_required", "denied", "", "",
                      "service-scoped token blocked: empty agent_id");
            res.status = 400;
            res.set_content(detail::a4_denial(res, 400, "agent_id is required",
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        // ADR-0050 typed read: a degraded store is a 503 (retryable),
        // never conflated with "agent has no service tag" — the
        // pre-migration read collapsed both to "", which happened to
        // deny (fail-closed) but audited the outage as a scope MISMATCH,
        // hiding the real cause from the operator.
        auto service_tag = tag_store_->get_tag(agent_id, std::string(authz::kServiceTagKey));
        if (!service_tag) {
            audit_log(req, "auth.scoped_permission_required", "denied", agent_id, "",
                      "service-scoped token blocked: tag store degraded");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503,
                                              "tag store unavailable, cannot verify scope",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return ScopedGateOutcome::Unavailable;
        }
        const std::string agent_service = service_tag->value_or(std::string{});
        if (agent_service != session->token_scope_service) {
            audit_log(req, "auth.scoped_permission_required", "denied", agent_id,
                      "agent service '" + agent_service + "' does not match token scope '" +
                          session->token_scope_service + "'");
            res.status = 403;
            // Was the third denial shape ({"error":"forbidden","detail":...});
            // now the unified A4 envelope like every other gate (#1470).
            res.set_content(detail::a4_denial(res, 403,
                                              "agent is not in service '" +
                                                  session->token_scope_service + "'",
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return ScopedGateOutcome::Denied;
        }
        // Last: the ceiling and the tag bound the token from the service side, this bounds it
        // by what the account that minted it can do to this agent NOW. After them, so a
        // request they refuse keeps its answer and pays no account read.
        const auto minter =
            authz::service_minter_check(auth_mgr_, scim_store_, *rbac_store_, mgmt_group_store_,
                                        session->username, securable_type, operation, agent_id);
        if (minter.verdict != authz::MinterVerdict::Admit) {
            refuse_service_minter(req, res, "auth.scoped_permission_required", "Agent", agent_id,
                                  perm, minter, authz::MinterRefusalForm::kGate,
                                  session->api_token_id);
            return minter.verdict == authz::MinterVerdict::Degraded ? ScopedGateOutcome::Unavailable
                                                                    : ScopedGateOutcome::Denied;
        }
        return ScopedGateOutcome::Admitted;
    }

    // #1717 (ADR-0017 ship-now HIGH): gate on `rbac_enforcement_in_effect`, NOT
    // raw `is_rbac_enabled` — same fail-closed-on-corrupt reasoning as
    // `require_permission` above. A corrupt rbac.db enters here and denies via
    // `check_scoped_permission` on the dead handle rather than falling through to
    // the legacy Read-allow.
    if (rbac_store_ && rbac_enforcement_in_effect(rbac_store_)) {
        // #3739: the checked variant tells a degrade-driven deny (a store read failed) from a
        // definitive one, so the durable audit row can too. The RESPONSE is unchanged either way:
        // a degraded scoped check is still a fail-closed 403 (ADR-0041 deny-on-degrade), not a 503.
        // The detail keeps the `RBAC denied` prefix (a denial either way) and adds a greppable
        // `read degraded:` token that does NOT reuse the 503 forms' "RBAC read degraded resolving
        // the ITServiceOwner ceiling" phrase (upgrading.md's runbook keys on that phrase). The
        // same store label is returned as the outcome class (MgmtGroupReadDegraded or
        // RbacReadDegraded), so a typed caller learns what the audit row says.
        const auto scoped = rbac_store_->check_scoped_permission_checked(
            session->username, securable_type, operation, agent_id, mgmt_group_store_);
        if (!scoped.has_value() || !*scoped) {
            std::string denial_detail = "RBAC denied " + securable_type + ":" + operation;
            ScopedGateOutcome refused = ScopedGateOutcome::Denied;
            if (!scoped.has_value()) {
                refused = scoped.error() == kRbacErrMgmtGroupReadDegraded
                              ? ScopedGateOutcome::MgmtGroupReadDegraded
                              : ScopedGateOutcome::RbacReadDegraded;
                denial_detail += " (read degraded: " + std::string(degraded_store(refused)) + ")";
            }
            // target_type/target_id/detail spelled out: passing the id and the message
            // positionally lands the id in `target_type` and the message in `target_id` (#3219).
            audit_log(req, "auth.scoped_permission_required", "denied", "Agent", agent_id,
                      denial_detail);
            res.status = 403;
            const std::string perm = securable_type + ":" + operation;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return refused;
        }
        return ScopedGateOutcome::Admitted;
    }

    // Legacy fallback: write/delete/execute/approve require admin (effective_role
    // — defense-in-depth; the is_elevated short-circuit above already returned for
    // elevated sessions).
    // #2376 topology floor: mirrors require_permission's floor above. Wave 7
    // PR7b (app_usage) is the first floored (securable, operation) pair to
    // reach this scoped variant — `Forensics:Read`, routed here via
    // `app_usage_routes.cpp`'s scoped gate (see the `{"Forensics", "Read"}`
    // entry in authz_topology_floor.hpp). It was floored defensively before
    // that, so a FUTURE scoped topology read cannot silently bypass the
    // floor — flooring only one of the two structurally identical legacy
    // branches is the "second copy" defect this repo keeps re-learning. See
    // authz_topology_floor.hpp for the rationale.
    const bool floored = topology_floor_applies(securable_type, operation);
    // #2963: mirrors require_permission's exemption above — no floored
    // (securable, operation) pair reaches this scoped variant today, but
    // it is checked anyway so a future scoped self-service op cannot
    // silently fall on the wrong side of this (same "second copy" lesson
    // as the topology floor comment above).
    const bool self_service_exempt =
        !floored && legacy_self_service_allow(securable_type, operation);
    if ((operation != "Read" || floored) && !self_service_exempt &&
        auth::effective_role(*session) != auth::Role::admin) {
        const std::string reason =
            (floored ? std::string("topology floor: non-admin role denied ")
                     : std::string("non-admin role denied ")) +
            securable_type + ":" + operation +
            (session->mcp_tier.empty() ? "" : " (mcp_tier=" + session->mcp_tier + ")");
        audit_log(req, "auth.scoped_permission_required", "denied", agent_id, reason);
        if (floored) {
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_topology_floor_denied_total",
                           {{"permission", securable_type + ":" + operation}})
                    .increment();
            }
        }
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "admin role required",
                                          detail::A4ErrorOpts{.permission = securable_type + ":" +
                                                                    operation}),
                        "application/json");
        return ScopedGateOutcome::Denied;
    }
    return ScopedGateOutcome::Admitted;
}

bool AuthRoutes::require_scoped_permission(const httplib::Request& req, httplib::Response& res,
                                           const std::string& securable_type,
                                           const std::string& operation,
                                           const std::string& agent_id) {
    return require_scoped_permission_outcome(req, res, securable_type, operation, agent_id) ==
           ScopedGateOutcome::Admitted;
}

ListReadGate AuthRoutes::require_list_read(const httplib::Request& req, httplib::Response& res,
                                           const std::string& securable_type,
                                           const std::string& operation) {
    // Postcondition on EVERY admit, in one place so a branch added to the body later cannot miss
    // it: a service-scoped session is never admitted unrestricted (the same predicate and
    // responder as require_fleet_read). The engine branch refuses it earlier; this is the backstop.
    // An admit that carries no session cannot be checked, so it is refused too (fail CLOSED).
    ListReadGate gate = require_list_read_unchecked(req, res, securable_type, operation);
    if (gate.admitted &&
        !(gate.session && authz::service_scope_authority_ok(*gate.session, gate.scope))) {
        gate.admitted = false;
        gate.scope.reset();
        const auth::Session no_session{};
        refuse_service_scoped_unrestricted(req, res, gate.session ? *gate.session : no_session,
                                           securable_type + ":" + operation,
                                           authz::UnrestrictedRefusalGate::kListRead,
                                           authz::UnrestrictedRefusalSite::kPostcondition);
    }
    return gate;
}

ListReadGate AuthRoutes::require_list_read_unchecked(const httplib::Request& req,
                                                     httplib::Response& res,
                                                     const std::string& securable_type,
                                                     const std::string& operation) {
    ListReadGate gate;
    const std::string perm = securable_type + ":" + operation;

    auto session = require_auth(req, res);
    if (!session)
        return gate;
    gate.session = *session;

    // Structurally Read-only: the MCP approval-ticket branch never applies to
    // this gate (mcp::requires_approval only fires for Write/Delete/Execute,
    // mcp_policy.hpp), and this prevents a future caller from accidentally
    // routing a mutation through a primitive whose legacy-open branch can
    // return an unfiltered admit.
    if (operation != "Read") {
        audit_log(req, "auth.permission_required", "denied", "", "",
                  "list-read gate accepts Read operations only: " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "list-read gate accepts Read operations only",
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return gate;
    }

    // JIT admin elevation: same semantics as require_permission — full admin
    // for the elevation window, no underlying grant needed. Do NOT call
    // authorize_list_read here: it has no elevation concept, so an elevated
    // session with zero RBAC grants would otherwise be denied (the
    // regression the first #3038 fix attempt shipped, closed here).
    // The service-scope belt require_permission carries is kept on purpose: an elevation must
    // never let a service-scoped token past the default-deny below (unreachable today, since only
    // cookie sessions are elevated).
    if (auth::is_elevated(*session) && session->token_scope_service.empty()) {
        gate.admitted = true;
        return gate; // scope stays nullopt: unfiltered
    }

    // Engine principals have NO legacy or service-scoped authority — their
    // only authority is an explicit RBAC assignment (design §4.2
    // default-deny). authorize_list_read's own legacy-open branch would
    // otherwise hand an engine credential fleet-wide read the moment RBAC is
    // disabled; resolve engine sessions here, RBAC-only, or deny.
    if (session->is_engine()) {
        // A service-scoped engine session (a corrupted row: minting refuses it) is refused
        // FIRST, before any store read, so grant and RBAC state do not matter. Inside the engine
        // branch, so the order elevated, engine, mcp_tier, service, RBAC is unchanged.
        if (!session->token_scope_service.empty()) {
            refuse_service_scoped_unrestricted(req, res, *session, perm,
                                               authz::UnrestrictedRefusalGate::kListRead,
                                               authz::UnrestrictedRefusalSite::kEngineEntry);
            return gate;
        }
        if (!rbac_store_ || !rbac_store_->is_open()) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "engine principal denied: RBAC store unavailable");
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000,
                                                                  .permission = perm}),
                            "application/json");
            return gate;
        }
        // The checked read: a failed read is a retryable 503, not the 403 of "no grant".
        // `engine_grant_checked` also answers a retryable error, not a 403, when the enforcement
        // state itself cannot be confirmed (a stale cached-disabled view).
        const auto engine_grant =
            engine_grant_checked(rbac_store_, session->username, securable_type, operation);
        if (!engine_grant) {
            // A fixed token, never the error text (a failed read's text carries libpq output).
            audit_log(req, "auth.permission_required", "failure", "", "",
                      (engine_grant.error() == kRbacErrEnforcementUnconfirmed
                           ? "engine principal: RBAC enforcement state unconfirmed for "
                           : "engine principal: authorization read failed for ") +
                          perm);
            res.status = 503;
            res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                              detail::A4ErrorOpts{.retry_after_ms = 5000}),
                            "application/json");
            return gate;
        }
        if (!*engine_grant) {
            audit_log(req, "auth.permission_required", "denied", "", "",
                      "engine principal denied " + perm);
            res.status = 403;
            res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                              detail::A4ErrorOpts{.permission = perm}),
                            "application/json");
            return gate;
        }
        gate.admitted = true; // current engine grants are fleet-wide only
        return gate;
    }

    // MCP-tier tokens: tier policy precedes RBAC (matches require_permission).
    // Falls through on allow — an allowed MCP token continues below with its
    // creator's role/authority.
    if (!session->mcp_tier.empty() &&
        !mcp::tier_allows(session->mcp_tier, securable_type, operation)) {
        audit_log(req, "auth.permission_required", "denied", "", "",
                  "MCP token tier '" + session->mcp_tier + "' does not allow " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "MCP token tier does not allow " + perm,
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return gate;
    }

    // This fleet-wide list-read aggregate deliberately refuses service-scoped
    // credentials outright — unlike require_permission's service-scoped
    // branch (which checks the ITServiceOwner role and, for
    // require_scoped_permission, the target agent's own service tag), a
    // flat list-read gate has no single agent_id to scope the token's
    // service against, so admitting it would hand a service-scoped token the
    // WHOLE fleet's data.
    // No `.permission` on the body (routed-concern clause 5): this is a blanket deny of the
    // credential class, so granting `perm` to anyone would not admit this caller.
    if (!session->token_scope_service.empty()) {
        audit_log(req, "auth.permission_required", "denied", "", "",
                  "service-scoped token '" + session->token_scope_service +
                      "' cannot read the fleet-wide list-read aggregate: " + perm);
        res.status = 403;
        res.set_content(
            detail::a4_denial(res, 403,
                              "service-scoped tokens cannot read the fleet-wide status rollup"),
            "application/json");
        return gate;
    }

    // Wholly unwired RBAC subsystem: exact current legacy semantics (mirrors
    // require_permission's rbac_store_==nullptr short-circuit to legacy —
    // authorize_list_read cannot be called on a null store).
    if (!rbac_store_) {
        gate.admitted = true;
        return gate;
    }

    auto decision = rbac_store_->authorize_list_read(session->username, securable_type,
                                                      operation, mgmt_group_store_);
    if (decision.read_failed) {
        // DenyAll because a READ failed, not because the caller holds no grant: retryable, and
        // never a 403 a client would read as a permanent "no grant".
        // An outage is not cured by any grant: no `.permission` in the body, and a `failure`
        // row (no authorization decision was made).
        audit_log(req, "auth.permission_required", "failure", "", "",
                  "RBAC list read " + perm + " blocked: authorization read failed");
        res.status = 503;
        res.set_content(detail::a4_denial(res, 503, "authorization store unavailable",
                                          detail::A4ErrorOpts{.retry_after_ms = 5000}),
                        "application/json");
        return gate;
    }
    switch (decision.decision) {
    case ListReadDecision::DenyAll:
        audit_log(req, "auth.permission_required", "denied", "", "",
                  "RBAC denied list read " + perm);
        res.status = 403;
        res.set_content(detail::a4_denial(res, 403, "permission denied: " + perm,
                                          detail::A4ErrorOpts{.permission = perm}),
                        "application/json");
        return gate;
    case ListReadDecision::AdmitAll:
        gate.admitted = true;
        return gate; // scope stays nullopt: unfiltered (global grant, or legacy-open)
    case ListReadDecision::AdmitScoped:
        gate.admitted = true;
        gate.scope = std::move(decision.visible_agents); // engaged even when empty (INV-2)
        return gate;
    }
    return gate; // unreachable — fail-closed default (admitted stays false)
}

std::string AuthRoutes::session_cookie_attrs() const {
    std::string attrs = "; Path=/; HttpOnly; SameSite=Lax; Max-Age=28800";
    if (cfg_.https_enabled) {
        attrs += "; Secure";
    }
    return attrs;
}

AuditEvent AuthRoutes::make_audit_event(const httplib::Request& req, const std::string& action,
                                        const std::string& result) {
    AuditEvent event;
    event.action = action;
    event.result = result;
    event.source_ip = req.remote_addr;
    event.user_agent = req.get_header_value("User-Agent");
    // Actor class (ADR-1005 Phase 3a) — by credential presentation, same basis
    // principal_class_of already uses for the HTTP request metric.
    event.principal_class = std::string(principal_class_of(req));

    // Resolve principal via cookie / Bearer token / X-Yuzu-Token (same as require_auth).
    // Without this, audit rows for API-token-authenticated requests (REST API automation
    // and every MCP tool call) would have an empty `principal`, breaking the audit trail.
    auto session = resolve_session(req);
    // The credential can stop resolving in the middle of a request (a revoke, a sign-out, the
    // handler's own invalidation). The row still names who the request was authenticated as.
    if (!session)
        if (const auto* first = request_pin::first_actor())
            session = *first;
    if (session) {
        event.principal = session->username;
        // effective_role so an action taken under an active JIT elevation is
        // audited as `admin` (the role it was AUTHORIZED as), not the base role —
        // SOC 2 evidence-integrity (#1748 H1). A no-op for non-elevated sessions.
        event.principal_role = auth::role_to_string(auth::effective_role(*session));
        // A token's role is resolved afresh each time, from reads that can fail or a grant that
        // can go mid-request. The row names the role the request was admitted with (labelling
        // only; no gate reads it).
        if (!session->api_token_id.empty())
            if (const auto role = request_pin::gate_role())
                event.principal_role = auth::role_to_string(*role);
        event.session_id = session_correlator(req);
        // principal_class_of(req) above can only distinguish by credential
        // presentation (bearer token → "agent"), which mislabels an engine
        // principal's bearer-token requests. Re-stamp from the resolved
        // session's engine classification (Session::is_engine()) so
        // engine-principal actions are audited truthfully as "engine"
        // (design §6 / adr-1005-execution-plan
        // Decision 9 — the AuditStore column reports it now; the HTTP metric
        // is deferred to 4.5).
        if (session->is_engine()) {
            event.principal_class = "engine";
        }
    }
    return event;
}

void AuthRoutes::expire_mfa_pending_for_test(const std::string& pending_token,
                                             std::chrono::milliseconds elapsed) {
    std::lock_guard lock(mfa_pending_mu_);
    const auto it = mfa_pending_.find(pending_token);
    if (it == mfa_pending_.end())
        return;
    it->second.expires_at -=
        std::chrono::duration_cast<std::chrono::steady_clock::duration>(elapsed);
}

void AuthRoutes::reap_mfa_pending_locked() {
    auto now = std::chrono::steady_clock::now();
    std::erase_if(mfa_pending_, [&](const auto& p) { return now > p.second.expires_at; });
}

bool AuthRoutes::audit_log(const httplib::Request& req, const std::string& action,
                           const std::string& result, const std::string& target_type,
                           const std::string& target_id, const std::string& detail) {
    if (g_probe_scope && g_probe_scope->stream_recheck)
        return true; // a stream recheck, any caller class: the stream's close row replaces these
    if (g_probe_scope && g_probe_scope->withhold_all)
        return true; // the read-tier probe (#4654 R6): not an access attempt, any credential
    if (g_probe_scope && g_probe_scope->session &&
        denial_row_may_be_withheld(*g_probe_scope->session))
        return true; // an interactive cookie session's probe: nothing was attempted
    if (!audit_store_)
        return true; // audit-off deployment — not a failure relative to config
    auto event = make_audit_event(req, action, result);
    event.target_type = target_type;
    event.target_id = target_id;
    event.detail = detail;
    auto ok = audit_store_->log(event);
    if (!ok) {
        // SOC 2 CC7.2 — surface audit-write failures via spdlog so on-call
        // has a signal short of the row-count metric. The wrapper still
        // returns false so the caller can decide whether to abort the
        // surrounding operation; most call sites legitimately fire-and-
        // forget the return value (matches the historical contract).
        // CWE-117: target_id is caller-controlled on the legacy `/api/responses/(.+)`
        // route (an unrestricted instruction id), so every field is neutralised
        // exactly as `try_persist_audit` does; the raw value stays in the audit row.
        spdlog::warn("audit_log: AuditStore::log failed for action='{}' target_type='{}' "
                     "target_id='{}'",
                     audit_token(action), audit_token(target_type),
                     audit_token(std::string_view(target_id).substr(0, 256)));
    }
    return ok;
}

AuditEvent AuthRoutes::make_audit_event_for_principal(
    const httplib::Request& req, const std::string& action, const std::string& result,
    const std::string& principal, const std::string& principal_role,
    const std::string& target_type, const std::string& target_id, const std::string& detail,
    const std::string& principal_class_override) const {
    AuditEvent event;
    event.action = action;
    event.result = result;
    event.source_ip = req.remote_addr;
    event.user_agent = req.get_header_value("User-Agent");
    event.principal = principal;
    event.principal_role = principal_role;
    event.target_type = target_type;
    event.target_id = target_id;
    event.detail = detail;
    // Actor class (ADR-1005 Phase 3a) — same basis as make_audit_event; this
    // constructor exists precisely for the pre-session sites (login/MFA/OIDC
    // callback), so the request itself is still the only signal available.
    event.principal_class = principal_class_override.empty()
                                ? std::string(principal_class_of(req))
                                : principal_class_override;
    // Stamped like make_audit_event so a row written by this path carries the same
    // session correlator: the digest of any cookie the request carries; empty when it
    // carries none, as at most pre-session login sites.
    event.session_id = session_correlator(req);
    return event;
}

bool AuthRoutes::audit_log_for_principal(const httplib::Request& req, const std::string& action,
                                         const std::string& result, const std::string& principal,
                                         const std::string& principal_role,
                                         const std::string& target_type,
                                         const std::string& target_id,
                                         const std::string& detail,
                                         const std::string& principal_class_override) {
    if (!audit_store_)
        return true;
    const auto event =
        make_audit_event_for_principal(req, action, result, principal, principal_role, target_type,
                                       target_id, detail, principal_class_override);
    auto ok = audit_store_->log(event);
    if (!ok) {
        // CWE-117: `target_id` is caller-controlled on the routes that reach this writer
        // with a request-supplied id (POST and DELETE /api/v1/quarantine), and `principal`
        // is a pre-auth username at the login sites, so every field is neutralised exactly
        // as `audit_log` does; the raw value stays in the audit row.
        spdlog::warn("audit_log_for_principal: AuditStore::log failed for action='{}' "
                     "principal='{}' target_id='{}'",
                     audit_token(action), audit_token(principal), audit_token(target_id));
    }
    return ok;
}

bool AuthRoutes::audit_log_for_session(const httplib::Request& req, const auth::Session& session,
                                       const std::string& principal_role,
                                       const std::string& action, const std::string& result,
                                       const std::string& target_type,
                                       const std::string& target_id, const std::string& detail) {
    // Same fields `make_audit_event` stamps for a resolved session: the principal, the role
    // handed in (the caller captures `effective_role` once per binding), the engine class (an
    // engine principal audits as "engine", not the "agent" its bearer presentation implies)
    // and, via `make_audit_event_for_principal`, the session correlator and source fields.
    return audit_log_for_principal(req, action, result, session.username, principal_role,
                                   target_type, target_id, detail,
                                   session.is_engine() ? "engine" : std::string{});
}

AuthRoutes::AuditAsSessionFn AuthRoutes::audit_as_session_fn() {
    return [this](const httplib::Request& req, const auth::Session& session,
                  const std::string& principal_role, const std::string& action,
                  const std::string& result, const std::string& target_type,
                  const std::string& target_id, const std::string& detail) {
        return audit_log_for_session(req, session, principal_role, action, result, target_type,
                                     target_id, detail);
    };
}

AuthRoutes::AuditEventForSessionFn AuthRoutes::audit_event_for_session_fn() {
    return [this](const httplib::Request& req, const auth::Session& session,
                  const std::string& principal_role, const std::string& action,
                  const std::string& result, const std::string& target_type,
                  const std::string& target_id) {
        // The same arguments, in the same order, `audit_log_for_session` hands
        // `audit_log_for_principal` (which builds its row with this very builder).
        return make_audit_event_for_principal(req, action, result, session.username,
                                              principal_role, target_type, target_id,
                                              /*detail=*/{},
                                              session.is_engine() ? "engine" : std::string{});
    };
}

void AuthRoutes::record_enroll_credential_changed(const httplib::Request& req,
                                                  const std::string& username, auth::Role role) {
    audit_log_for_principal(req, "mfa.enroll.failed", "error", username,
                            auth::role_to_string(role), "User", username, "credential_changed");
    emit_event("mfa.enroll.failed", req,
               {{"source_ip", req.remote_addr},
                {"username", username},
                {"reason", "credential_changed"}},
               {}, Severity::kWarn);
}

bool AuthRoutes::deny_service_scoped_session(const httplib::Request& req, httplib::Response& res,
                                             const std::string& action,
                                             const std::string& message,
                                             const std::string& target_type,
                                             const std::string& target_id,
                                             const std::string& permission) {
    auto session = require_auth(req, res);
    if (!session)
        return true; // require_auth already wrote 401/redirect; caller returns.
    if (session->token_scope_service.empty())
        return false;
    // Write the 403 FIRST, audit after: a throwing audit sink must not be
    // able to suppress the 403 (mirrors the per-file deny_service_scoped_*
    // family's ordering — see this method's declaration comment).
    res.status = 403;
    res.set_content(
        detail::a4_denial(res, 403, message, detail::A4ErrorOpts{.permission = permission}),
        "application/json");
    // `audit_log` calls into a concrete `AuditStore*`, not an injected
    // callback, so it cannot propagate a caller-supplied exception the way
    // the per-file `deny_service_scoped_*` family's `audit_fn`/`audit_fn_`
    // parameters could — but this try/catch matches their shape anyway
    // (Gate 4/consistency-auditor: a family that looks identical everywhere
    // is cheaper to reason about than one exception debated case-by-case).
    try {
        audit_log(req, action, "denied", target_type, target_id,
                 message + " (path=" + req.path + ")");
    } catch (const std::exception& e) {
        spdlog::warn("deny_service_scoped_session: audit_log threw: {}", e.what());
    } catch (...) {
        spdlog::warn("deny_service_scoped_session: audit_log threw (non-std)");
    }
    return true;
}

bool AuthRoutes::deny_service_scoped_service_tag_mutation(const httplib::Request& req,
                                                            httplib::Response& res,
                                                            const std::string& action,
                                                            const std::string& agent_id,
                                                            const std::string& key) {
    auto session = require_auth(req, res);
    if (!session)
        return true; // require_auth already wrote 401/redirect; caller returns.
    if (authz::service_scope_may_mutate_tag_key(session->token_scope_service, key))
        return false;
    // Write the 403 FIRST, audit after — same throw-safety ordering as
    // deny_service_scoped_session immediately above.
    res.status = 403;
    res.set_content(
        detail::a4_denial(res, 403,
                          authz::kServiceTagMutationDeniedMessage),
        "application/json");
    try {
        // Gate 4/#3289 hardening round: target_type="Tag" matches REST v1's
        // convention for this identical logical event (a denied tag
        // mutation) — not "Agent", which matched neither REST's nor any
        // other surface's convention. This does NOT resolve the separate,
        // pre-existing mismatch against server.cpp's own tag.set/tag.delete
        // success/failure rows, which use lowercase "tag" — this caller
        // (server.cpp, via the legacy dashboard routes) is a DIFFERENT file
        // from where this comment lives; see the routed-concern row for the
        // tracked residual.
        audit_log(req, action, "denied", "Tag", agent_id + ":" + key,
                 "service-scoped token blocked: cannot mutate the service tag (path=" +
                     req.path + ")");
    } catch (const std::exception& e) {
        spdlog::warn("deny_service_scoped_service_tag_mutation: audit_log threw: {}", e.what());
    } catch (...) {
        spdlog::warn("deny_service_scoped_service_tag_mutation: audit_log threw (non-std)");
    }
    return true;
}

void AuthRoutes::emit_event(const std::string& event_type, const httplib::Request& req,
                            const nlohmann::json& attrs, const nlohmann::json& payload_data,
                            Severity sev, const auth::Session* known) {
    if (!analytics_store_)
        return;
    AnalyticsEvent ae;
    ae.event_type = event_type;
    ae.severity = sev;
    ae.attributes = attrs;
    ae.payload = payload_data;

    auto session = known ? std::optional<auth::Session>(*known) : resolve_session(req);
    if (!session) // as make_audit_event: the event keeps the request's first actor
        if (const auto* first = request_pin::first_actor())
            session = *first;
    if (session) {
        ae.principal = session->username;
        // effective_role: an elevated session's analytics row reflects admin too
        // (#1748 H1/L4). No-op when not elevated.
        // A default-constructed session (`/logout` with no account to name) has no role either.
        if (!session->username.empty())
            ae.principal_role = auth::role_to_string(auth::effective_role(*session));
        // HASHED, never the raw cookie (ADR-0049 governance Gate 2, 2026-08-16):
        // this value is durably persisted into AnalyticsEventStore (unbounded
        // retention on Postgres, ADR-0049) and readable by anyone holding the
        // broad Infrastructure:Read permission via /api/analytics/recent — the
        // live bearer token is exactly what validate_session() accepts, so
        // storing it raw would let any Infrastructure:Read holder hijack the
        // session (including an elevated admin's, via role.elevation.granted
        // events). The hash still correlates events from the same session
        // (same cookie -> same hash) without being a redeemable credential.
        // The cookie guard and the fail-soft digest live in session_correlator.
        ae.session_id = session_correlator(req);
    }
    analytics_store_->emit(std::move(ae));
}

// ---------------------------------------------------------------------------
// Lockout-accounted password check (#5342, #8215)
// ---------------------------------------------------------------------------
// Extracted from POST /login's lockout-critical section so the self-service password change's
// current-password proof runs through the same reservation, accounting and evidence - there is no
// second copy of this section anywhere. See the header for the contract.
PasswordCheckResult AuthRoutes::verify_password_with_lockout(const std::string& username,
                                                             const std::string& password,
                                                             const httplib::Request& req,
                                                             const PasswordCheckOptions& opts) {
    const bool lockout_active = cfg_.auth_lockout_threshold > 0 && !opts.lockout_exempt;

    // 1. The caller's pre-verify gate (the sso-only local-login gate) runs FIRST, before any slot:
    // a refused attempt never hashes, so it must never consume (or be refused for lack of) shared
    // capacity. Under sso-only every name except the armed break-glass account is rejected here
    // with the one generic 401. The gate's only database read (the break-glass arm state) is
    // cached and single-flight (see the gate), so this position cannot park workers.
    if (opts.pre_verify_gate && !opts.pre_verify_gate())
        return {PasswordCheckOutcome::kGateRejected, std::nullopt, {}};

    // 2. PBKDF2 slot (WP03 perf-F1): bound the concurrent hashing process-wide, by class and per
    // source. NON-blocking, so a full lane answers 429 at once and never pins a worker. The armed
    // break-glass account (lockout-exempt on /login) keeps no lockout counter and takes its own
    // capped lane: ONE per client key, in a lane of min(4, cap/4) slots (1 on pools of
    // 10-15), and a reserved source also tries the 2 reserved slots first (#10879); a refusal is answered with the generic 401 by the /login handler (never a
    // distinguishable 429), so the busy lane does not tell a caller which name is the break-glass
    // user. Every other attempt takes its ordinary lane slot BEFORE the reservation below, so a
    // full budget answers 429 the same for a locked and an unlocked account (no lock-state
    // oracle there; NOTE the 401 for a locked account skips PBKDF2, so its latency still shows lock
    // state, exactly as before) and the slot is held across the reservation's one statement and the hash, the work
    // it bounds. Full => no hash, no strike. The slot is taken even when the password is
    // over-length (its hash is skipped): the request still does a database statement, so it
    // counts against the lane (a flood of unique unknown names with over-length passwords must
    // not escape the cap).
    const bool break_glass_attempt = opts.lockout_exempt && opts.metric_route == "login";
    const bool login_route = opts.metric_route == "login";
    std::optional<Pbkdf2Budget::Slot> pbkdf2_slot;
    // #8307: an over-length password never matches, so it never earns a known-device slot.
    if (break_glass_attempt) {
        pbkdf2_slot.emplace(acquire_pbkdf2(Pbkdf2Class::kBreakGlass, req, opts.metric_route));
    } else {
        pbkdf2_slot.emplace(acquire_pbkdf2(
            !login_route ? Pbkdf2Class::kAuthenticated : Pbkdf2Class::kUnauthenticated, req,
            opts.metric_route, login_route ? std::string{} : "u:" + username,
            login_route && !auth::password_exceeds_max(password) ? &username : nullptr));
    }
    if (!pbkdf2_slot->ok())
        return {PasswordCheckOutcome::kBusy, std::nullopt, {}};

    // 3. RESERVE the attempt in the database BEFORE verifying (#8215, #10879). One transaction
    // under the account's row lock checks both tiers, counts this attempt and arms a lock at its
    // threshold, on the database clock, so it is correct across replicas: one source gets at most
    // the source threshold before its lock arms, and unrecognised sources together at most the
    // account threshold (bounds: docs/auth-architecture.md "Account lockout"). `reserved ==
    // false` answers the same generic 401 as a bad password with NO hash and NO strike and burns
    // no PBKDF2 (the latency differs: an accepted residue). An unknown or inactive name matches no
    // row (reserved, count 0): it goes on to the dummy-hash verify, so it costs the same hash
    // work as a known one and creates no row. FAIL CLOSED: any error means the attempt could not
    // be counted, so nothing is verified and the caller answers a retryable 503. The row-lock
    // wait is bounded (AuthDB maps a 55P03 lock_timeout to RowLockTimeout, an empty lease to
    // StoreBusy); there is no per-process lock and no wait path here.
    // Skipped for a lockout-exempt attempt (the break-glass account) and when lockout is off.
    int reserved_count = 0;  // the SOURCE count this reservation returned (0: nothing reserved)
    bool armed_source = false;  // THIS attempt armed the source lock
    bool armed_account = false; // THIS attempt armed the account lock
    // #10879: the lockout tier is keyed on the same resolved client as the login rate limiter.
    const std::string source = client_key::resolve_login_client_key(req, client_key_cfg_).key;
    const AuthDB::PasswordLockoutPolicy policy{cfg_.auth_lockout_threshold,
                                               cfg_.auth_lockout_account_threshold,
                                               cfg_.auth_lockout_window_secs};
    // With no auth store wired at all there is no lockout state to consult (the unwired shape of
    // a test or a store-less boot; the MFA step fail-closes on its own): nothing is reserved.
    if (lockout_active && auth_mgr_.auth_db_ptr()) {
        auto* db = auth_mgr_.auth_db_ptr();
        std::expected<AuthDB::PasswordReservation, AuthDBError> rsv =
            db->reserve_password_attempt(username, source, policy);
        // A name the store cannot hold as a LOCAL account (malformed, or a `oidc:`/`saml:` id)
        // can never be locked: it takes the same path as an unknown name (nothing reserved,
        // dummy-hash verify), never a 503.
        if (!rsv && rsv.error() == AuthDBError::InvalidUsername) {
            spdlog::warn("reserve_password_attempt: '{}' is not a local-account name - nothing "
                         "reserved (source {})",
                         ::yuzu::log_key_token(username), req.remote_addr);
            rsv = AuthDB::PasswordReservation{};
        }
        if (!rsv) {
            spdlog::warn("reserve_password_attempt failed for '{}': error={} - refusing "
                         "fail-closed (503), nothing verified (source {})",
                         ::yuzu::log_key_token(username), static_cast<int>(rsv.error()),
                         req.remote_addr);
            if (auto* m = auth_mgr_.metrics_registry()) {
                // Both counters, as every other store-unavailable 503 on this path: the coarse
                // route-level total AND the reason split (#2396 adv-review CDX-P1-01).
                m->counter("yuzu_auth_secret_unavailable_total", {{"route", opts.metric_route}})
                    .increment();
                m->counter("yuzu_auth_read_degrade_total",
                           {{"route", opts.metric_route},
                            {"reason", degrade_reason(rsv.error())}})
                    .increment();
            }
            return {PasswordCheckOutcome::kStoreUnavailable, std::nullopt, {}};
        }
        if (!rsv->reserved) {
            // Metric + a rate-limited log line ONLY - deliberately no audit row AND no analytics
            // event per blocked attempt (a per-attempt row would amplify the audit and
            // analytics/SSE pipelines under a sustained brute force, governance UP-15). The
            // aggregate signal is the counter; the once-per-lock `auth.lockout.applied` audit
            // row is the durable evidence; the source IP is in the log line below (bounded by
            // the per-address login rate limiter).
            const char* scope = rsv->refused == AuthDB::LockScope::kSource ? "source" : "account";
            if (auto* m = auth_mgr_.metrics_registry())
                m->counter("yuzu_auth_lockout_blocked_total", {{"scope", scope}}).increment();
            spdlog::warn("Login blocked: account '{}' is locked, scope={} (source {})",
                         ::yuzu::log_key_token(username), scope, source);
            return {PasswordCheckOutcome::kLocked, std::nullopt, {}};
        }
        reserved_count = rsv->failed_count;
        armed_source = rsv->source_armed;
        armed_account = rsv->account_armed;
    }

    // Give this attempt's reservation back (success, or a fault that proved nothing). A failed
    // refund leaves the attempt counted (errs toward counting): see the docs' honest limits.
    // A failed refund is its OWN degrade reason (`lockout_refund_failed`): the login itself may
    // have succeeded, so it must not read as a pool or row-lock refusal of a request.
    const auto count_refund_failure = [&] {
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_read_degrade_total",
                       {{"route", opts.metric_route}, {"reason", "lockout_refund_failed"}})
                .increment();
    };
    // `retry_once` (the SUCCESS branch only: a verified correct password) retries a refund that
    // failed with StoreBusy / RowLockTimeout exactly once, no sleep; the failure is counted only
    // if the retry fails too. Every other refund is a single attempt. Answers which locks still
    // stand, or nullopt when the refund failed.
    const auto refund = [&](int count, bool retry_once) -> std::optional<AuthDB::PasswordRefund> {
        if (reserved_count <= 0)
            return AuthDB::PasswordRefund{};
        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            count_refund_failure();
            return std::nullopt;
        }
        const int max_attempts = retry_once ? 2 : 1;
        for (int attempt = 0; attempt < max_attempts; ++attempt) {
            std::optional<AuthDBError> err;
            if (refund_hook_for_test_)
                err = refund_hook_for_test_(attempt); // may throw (a refund that throws)
            if (!err) {
                auto r = db->refund_password_attempt(username, source, count, policy);
                if (r)
                    return *r;
                err = r.error();
            }
            const bool retriable =
                *err == AuthDBError::StoreBusy || *err == AuthDBError::RowLockTimeout;
            if (retriable && attempt + 1 < max_attempts)
                continue;
            spdlog::warn("refund_password_attempt failed for '{}': error={} - the attempt stays "
                         "counted toward lockout",
                         ::yuzu::log_key_token(username), static_cast<int>(*err));
            count_refund_failure();
            return std::nullopt;
        }
        return std::nullopt;
    };

    // The ONE release point of the reservation on an abnormal exit. An exception between the
    // reserve and the verdict (verify_password, PBKDF2, an allocation) would otherwise leave a
    // correct-password attempt counted and, if it was the arming attempt, a lock with no
    // `auth.lockout.applied` row. While UNRESOLVED the guard refunds exactly 1 on unwinding (no
    // verdict was reached, so no guess was evaluated); every branch below that reaches a verdict
    // calls resolve(): a verified WRONG password keeps its strike even if a later audit write
    // throws, and a success/transient branch has already refunded. Never throws.
    struct ReservationGuard {
        const decltype(refund)& release;
        bool unresolved;
        ReservationGuard(const decltype(refund)& r, bool u) noexcept : release(r), unresolved(u) {}
        ReservationGuard(const ReservationGuard&) = delete;
        ReservationGuard& operator=(const ReservationGuard&) = delete;
        ~ReservationGuard() noexcept {
            if (!unresolved)
                return;
            try {
                (void)release(1, false);
            } catch (...) {
            }
        }
        void resolve() noexcept { unresolved = false; }
    } reservation_guard{refund, reserved_count > 0};
    if (after_reserve_hook_for_test_)
        after_reserve_hook_for_test_();

    // #5342: an over-max password can never match a stored hash (no setting
    // site accepts one), so it is answered exactly like a wrong password - same
    // evidence, same lockout accounting - without running PBKDF2 over it.
    std::expected<auth::VerifiedCredential, auth::VerifyFailure> verified =
        std::unexpected(auth::VerifyFailure::kBadCredential);
    if (!auth::password_exceeds_max(password))
        verified = auth_mgr_.verify_password(username, password);
    // The lock evidence (audit row, event, metric), one per tier this attempt armed. Only ever
    // called AFTER verify_password: by the attempt that armed a lock when its password failed, or
    // when it did not but the lock still stands after the refund (a lowered threshold) or the
    // refund failed, on the success AND the transient exits (the lock then really is in force, so
    // the row is truthful; `note` says so). NOT callable from the guard's noexcept destructor: an
    // exception unwind whose refund fails leaves a lock with no row (a disclosed residual).
    const auto emit_lock_applied = [&](const char* scope, int threshold, const char* note) {
        // result uses the canonical ok|denied|error envelope vocabulary (the lock was applied
        // successfully); the warning *severity* is carried by the emit_event + metric, not the
        // audit result token. The applied row is the primary CC6.3 lock evidence, so a lost
        // write is surfaced (governance UP-14 / compliance SHOULD-1).
        if (!audit_log_for_principal(
                req, "auth.lockout.applied", "ok", username, "", "User", username,
                "threshold=" + std::to_string(threshold) +
                    " window_secs=" + std::to_string(cfg_.auth_lockout_window_secs) +
                    " scope=" + scope + " source=" + source + note)) {
            spdlog::error("audit emission FAILED for auth.lockout.applied user='{}' "
                          "- CC6.3 lock-event evidence lost",
                          ::yuzu::log_key_token(username));
        }
        emit_event("auth.lockout.applied", req,
                   {{"source_ip", req.remote_addr},
                    {"username", username},
                    {"scope", scope},
                    {"source", source}},
                   {}, Severity::kWarn);
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_lockout_applied_total", {{"scope", scope}}).increment();
        spdlog::warn("Account '{}' locked after {} failed login attempts, scope={} (source {})",
                     ::yuzu::log_key_token(username), threshold, scope, source);
    };
    // For the exits whose attempt was not a wrong password: evidence only for a lock in force.
    const auto emit_standing_locks = [&](const std::optional<AuthDB::PasswordRefund>& r) {
        const char* note = r ? " lock stands" : " refund failed, lock stands";
        if (armed_source && (!r || r->source_locked))
            emit_lock_applied("source", cfg_.auth_lockout_threshold, note);
        if (armed_account && (!r || r->account_locked))
            emit_lock_applied("account", cfg_.auth_lockout_account_threshold, note);
    };
    if (!verified && auth::is_transient(verified.error())) {
        // #5342 Gate 7 (sec-3): the password was never VERIFIED against the CURRENT credential
        // - an AuthDB read failed (before the compare, `find_user_or_hydrate`, or after a match,
        // the row recheck), or the stored credential changed under the row lock (a concurrent
        // password change). Not a guess: no on_bad_credential (no "login failed"
        // evidence row). The caller answers a retryable 503. A store read failure moves the
        // same two degrade series the reserve 503 above does, so an alert on the coarse series
        // sees every store-driven 503 on this path; a credential change is counted by
        // AuthManager's own yuzu_auth_credential_changed_during_verify_total.
        //
        // The reservation: both transient kinds give back exactly ONE (this attempt's own);
        // the older failures stay counted. A transient can arise AFTER the hash comparison
        // (`AuthManager::verify_password` rechecks the row after a match), but only for a
        // password that MATCHED the credential stored at compare time, which is the attempt
        // class a success refunds anyway; no wrong guess reaches the recheck. The 503 itself
        // is the same for every transient, so it adds no oracle a brownout did not already
        // give.
        // Resolve BEFORE the refund: a refund that throws after its SQL committed must not be
        // refunded a second time by the guard (it simply loses the refund: the fail-safe way).
        reservation_guard.resolve();
        const auto transient_refund = refund(1, false);
        // An ARMING attempt that hit a transient fault and whose lock stays in force (the refund
        // failed, or one strike back is not enough) writes the evidence here too.
        emit_standing_locks(transient_refund);
        if (verified.error() == auth::VerifyFailure::kStoreUnavailable) {
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_secret_unavailable_total", {{"route", opts.metric_route}})
                    .increment();
                // AuthDB::get_user / recheck_role_locked report every lease or
                // query failure as QueryFailed, hence the fixed reason token.
                m->counter("yuzu_auth_read_degrade_total",
                           {{"route", opts.metric_route},
                            {"reason", degrade_reason(AuthDBError::QueryFailed)}})
                    .increment();
            }
        }
        spdlog::warn("password verification for '{}' could not complete ({}) - transient, "
                     "attempt refunded (source {})",
                     ::yuzu::log_key_token(username),
                     verified.error() == auth::VerifyFailure::kStoreUnavailable
                         ? "auth store unavailable"
                         : "credential changed concurrently",
                     req.remote_addr);
        return {PasswordCheckOutcome::kTransient, std::nullopt, {}};
    }
    if (!verified) {
        // A verdict was reached: the strike stands whatever happens to the evidence below.
        reservation_guard.resolve();
        if (opts.on_bad_credential)
            opts.on_bad_credential();
        // The failure is ALREADY counted (the reservation above): nothing more to write. Only
        // the attempt that ARMED the lock emits the lock evidence, and only now that its
        // verify failed - never at reserve time, so a correct password on the threshold-th
        // attempt (refunded below) does not write a false CC6.3 lock row. Subsequent blocked
        // attempts are counted via the metric above, NOT audited.
        if (armed_source)
            emit_lock_applied("source", cfg_.auth_lockout_threshold, "");
        if (armed_account)
            emit_lock_applied("account", cfg_.auth_lockout_account_threshold, "");
        return {PasswordCheckOutcome::kBadCredential, std::nullopt, {}};
    }

    // Password verified - give back the reservation: subtract the source count it returned (this
    // attempt and this source's failures before it, which a success clears) from the source and
    // from the account, never reset, so other sources' failures and concurrent ones stay counted;
    // a lock lifts only if its count is under its threshold. Done before the caller's MFA
    // branching, so it covers every success exit. `auth.lockout.cleared` is evidenced only when
    // there WAS a failure to clear (the returned count includes this attempt, so more than 1);
    // routine successes at a zero counter write nothing, so they do not spam the audit log. A
    // failed refund does not fail the login (the password is right); the attempt stays counted.
    if (lockout_active && reserved_count > 0) {
        // Resolve BEFORE the refund (see the transient branch), then one bounded retry.
        reservation_guard.resolve();
        const auto refunded = refund(reserved_count, true);
        // The attempt that ARMED a lock that is still in force (the refund failed, or the count
        // stays at or above a lowered threshold) leaves a lock that no failed attempt will ever
        // write evidence for: write it here, with a marker (no new audit verb). The CRASH between
        // the reserve and this write still leaves a lock with no row: a disclosed residual.
        emit_standing_locks(refunded);
        if (refunded && reserved_count > 1) {
            if (!audit_log_for_principal(req, "auth.lockout.cleared", "ok", username,
                                         auth::role_to_string(verified->role), "User", username,
                                         opts.cleared_detail + " scope=source source=" + source)) {
                spdlog::warn("audit emission failed for auth.lockout.cleared user='{}'",
                             ::yuzu::log_key_token(username));
            }
            emit_event("auth.lockout.cleared", req,
                       {{"source_ip", req.remote_addr}, {"username", username}});
        }
    }
    return {PasswordCheckOutcome::kVerified, verified->role, std::move(verified->hash_hex),
            lockout_active ? source : std::string{}};
}

void AuthRoutes::count_budget_refusal(const std::string& route, const char* cls,
                                      const char* reason) {
    if (auto* m = auth_mgr_.metrics_registry())
        m->counter("yuzu_auth_pbkdf2_budget_rejected_total",
                   {{"route", route}, {"class", cls}, {"reason", reason}})
            .increment();
}

void AuthRoutes::load_device_cookie_key() {
    device_key_.reset();
    auto* m = auth_mgr_.metrics_registry();
    // Off by configuration: the gauge stays unset, so its alert does not fire.
    if (cfg_.auth_mode == "sso-only")
        return;
    const char* reason = "no_auth_store";
    if (auto* db = auth_mgr_.auth_db_ptr()) {
        if (auto key = db->load_or_create_device_cookie_key())
            device_key_ = device_cookie::Key{key->id, std::move(key->secret)};
        else
            reason = degrade_reason(key.error());
    }
    if (!device_key_)
        spdlog::warn("known-device cookie key could not be loaded ({}): no cookie is issued or "
                     "honoured until a restart loads it (an unreadable stored row must be "
                     "deleted first), so a flood of login attempts can refuse returning "
                     "browsers too",
                     reason);
    if (m)
        m->gauge("yuzu_auth_device_key_ready").set(device_key_ ? 1.0 : 0.0);
}

std::optional<device_cookie::Claim> AuthRoutes::device_claim(const httplib::Request& req) const {
    if (!device_key_ || cfg_.auth_mode == "sso-only")
        return std::nullopt;
    const auto value = find_cookie_value(req.get_header_value("Cookie"),
                                         device_cookie::cookie_name(cfg_.https_enabled));
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    return device_cookie::verify(*device_key_, value, now);
}

std::string AuthRoutes::device_cookie_limiter_key(const httplib::Request& req) const {
    if (req.method != "POST" || (req.path != "/login" && req.path != "/login/mfa"))
        return {};
    const auto claim = device_claim(req);
    return claim ? device_cookie::account_key(*claim) : std::string{};
}

namespace {
thread_local bool device_only_admission = false;
}

void AuthRoutes::note_device_only_admission(bool device_only) {
    device_only_admission = device_only;
}

bool AuthRoutes::take_device_only_admission() {
    return std::exchange(device_only_admission, false);
}

std::optional<bool> AuthRoutes::device_account_matches(const device_cookie::Claim& claim,
                                                       const std::string& username) const {
    auto* db = auth_mgr_.auth_db_ptr();
    if (!db || !device_key_ ||
        (!cfg_.break_glass_user.empty() && username == cfg_.break_glass_user))
        return false;
    const auto account = db->device_account(username);
    if (!account)
        return std::nullopt;
    return *account && (*account)->id == claim.user_id &&
           device_cookie::detail::equal_const_time(
               claim.pw_tag, device_cookie::password_tag(*device_key_, (*account)->password_hash));
}

bool AuthRoutes::refuse_device_only(const httplib::Request& req, httplib::Response& res,
                                    const std::optional<std::string>& username) const {
    const auto claim = device_claim(req);
    if (claim && username) {
        const auto matches = device_account_matches(*claim, *username);
        if (matches.value_or(false))
            return false;
        if (auto* m = auth_mgr_.metrics_registry(); m && !matches)
            m->counter("yuzu_auth_device_lane_total", {{"result", "store_error"}}).increment();
    }
    write_rate_limited_response(res);
    return true;
}

Pbkdf2Budget::Slot AuthRoutes::try_device_lane(const httplib::Request& req,
                                               const std::string& username) {
    const auto claim = device_claim(req);
    if (!claim || (!cfg_.break_glass_user.empty() && username == cfg_.break_glass_user))
        return {};
    const auto count = [this](const char* result) {
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_device_lane_total", {{"result", result}}).increment();
    };
    // Slot first, so the database read below is bounded by the lane and the per-account rate.
    auto slot = pbkdf2_budget_.try_acquire_device(device_cookie::account_key(*claim));
    if (!slot.ok()) {
        count(slot.refusal() == Pbkdf2Refusal::kRate           ? "rate_limited"
              : slot.refusal() == Pbkdf2Refusal::kPerPrincipal ? "account_busy"
                                                               : "lane_full");
        return slot;
    }
    const auto matches = device_account_matches(*claim, username);
    if (!matches) {
        count("store_error");
        return {};
    }
    if (!*matches) {
        count("mismatch");
        return {};
    }
    count("admitted");
    return slot;
}

void AuthRoutes::issue_device_cookie(httplib::Response& res, const std::string& username,
                                     const std::string& verified_hash_hex) {
    auto* db = auth_mgr_.auth_db_ptr();
    if (!device_key_ || !db || cfg_.auth_mode == "sso-only" ||
        (!cfg_.break_glass_user.empty() && username == cfg_.break_glass_user))
        return;
    const auto account = db->device_account(username);
    // A password changed since the verify: no cookie for the older one.
    if (!account || !*account || (*account)->password_hash != verified_hash_hex)
        return;
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    const auto value = device_cookie::mint(*device_key_, (*account)->id, verified_hash_hex, now);
    if (!value.empty())
        res.set_header("Set-Cookie", device_cookie::set_cookie_header(cfg_.https_enabled, value));
}

Pbkdf2Budget::Slot AuthRoutes::acquire_pbkdf2(Pbkdf2Class cls, const httplib::Request& req,
                                              const std::string& route,
                                              const std::string& principal,
                                              const std::string* device_username) {
    // #8307: the per-source and break-glass keys are the resolved client (canonical address,
    // IPv6 on its /64, a trusted proxy's X-Forwarded-For claim), not the raw TCP peer. Not
    // counted here: the pre-routing login limiter counts each login-bucket request once.
    const auto client = client_key::resolve_login_client_key(req, client_key_cfg_);
    // #10879: a login or recovery-code hash from a reserved source tries the extra lane first and
    // falls back to its ordinary class. It does not depend on the submitted name, so it tells a
    // caller nothing about which account is the break-glass one.
    // The authenticated step-up recovery check keeps its per-principal cap: it takes no extra slot.
    if (client.reserved && (route == "login" || (route == "mfa_recovery" &&
                                                 cls == Pbkdf2Class::kUnauthenticated))) {
        if (auto extra = pbkdf2_budget_.try_acquire(Pbkdf2Class::kReserved); extra.ok())
            return extra;
    }
    auto slot = pbkdf2_budget_.try_acquire(cls, client.key, principal);
    if (!slot.ok()) {
        // #8307: reserved, then ordinary, then the known-device lane. A request it does not
        // admit is refused exactly as one with no cookie.
        if (device_username) {
            if (auto device = try_device_lane(req, *device_username); device.ok())
                return device;
        }
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_pbkdf2_budget_rejected_total",
                       {{"route", route},
                        {"class", cls == Pbkdf2Class::kUnauthenticated ? "unauthenticated"
                                    : cls == Pbkdf2Class::kBreakGlass   ? "break_glass"
                                                                        : "authenticated"},
                        {"reason", to_string(slot.refusal())}})
                .increment();
    }
    return slot;
}

namespace {
/// Exactly 6 ASCII digits is a TOTP code; anything else takes the recovery-code (PBKDF2) path.
bool mfa_code_is_totp_shape(const std::string& code) {
    if (code.size() != 6)
        return false;
    for (char c : code)
        if (c < '0' || c > '9')
            return false;
    return true;
}
} // namespace

void AuthRoutes::refuse_pbkdf2_busy(httplib::Response& res) {
    res.status = 429;
    res.set_header("Retry-After", "2");
    res.set_content(detail::a4_error(res, "too many concurrent authentication attempts, retry shortly",
                                     {.retry_after_ms = 2000}),
                    "application/json");
}

void AuthRoutes::mark_login_source_known(const std::string& username,
                                         const std::string& verified_hash_hex,
                                         const httplib::Request& req) {
    // The sso-only break-glass account keeps no lockout state in either tier.
    const bool exempt = cfg_.auth_mode == "sso-only" && !cfg_.break_glass_user.empty() &&
                        username == cfg_.break_glass_user;
    auto* db = auth_mgr_.auth_db_ptr();
    if (cfg_.auth_lockout_threshold <= 0 || exempt || !db)
        return;
    const auto source = client_key::resolve_login_client_key(req, client_key_cfg_).key;
    auto r = db->mark_source_known(username, source, verified_hash_hex);
    // One retry on contention: the account being sprayed is when recognition matters.
    if (!r && (r.error() == AuthDBError::StoreBusy || r.error() == AuthDBError::RowLockTimeout))
        r = db->mark_source_known(username, source, verified_hash_hex);
    if (!r) {
        spdlog::warn("mark_source_known failed for '{}': error={} - this source stays "
                     "unrecognised",
                     ::yuzu::log_key_token(username), static_cast<int>(r.error()));
    }
}

int AuthRoutes::mfa_budget_threshold() const {
    return cfg_.auth_lockout_threshold > 0 ? cfg_.auth_lockout_threshold
                                           : kMfaBudgetDefaultThreshold;
}
int AuthRoutes::mfa_budget_window() const {
    return cfg_.auth_lockout_window_secs > 0 ? cfg_.auth_lockout_window_secs
                                             : kMfaBudgetDefaultWindowSecs;
}

AuthRoutes::MfaReserved AuthRoutes::mfa_budget_reserve(const std::string& username) {
    auto* db = auth_mgr_.auth_db_ptr();
    if (!db)
        return {MfaBudget::kStoreUnavailable, false};
    auto r = db->reserve_mfa_attempt(username, mfa_budget_threshold(), mfa_budget_window());
    if (!r) {
        spdlog::error("reserve_mfa_attempt failed for '{}' (error={}) - refusing before "
                      "verification (fail-closed)",
                      username, static_cast<int>(r.error()));
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_mfa_budget_unavailable_total").increment();
        return {MfaBudget::kStoreUnavailable, false};
    }
    if (!r->reserved) {
        if (auto* m = auth_mgr_.metrics_registry())
            m->counter("yuzu_auth_mfa_lockout_blocked_total").increment();
        return {MfaBudget::kLocked, false};
    }
    return {MfaBudget::kOpen, r->just_locked};
}

void AuthRoutes::mfa_budget_note_failure(const httplib::Request& req, const std::string& username,
                                         const std::string& role_str, const MfaReserved& r) {
    if (!r.just_locked)
        return;
    if (!audit_log_for_principal(req, "auth.mfa.lockout.applied", "ok", username, role_str,
                                 "User", username,
                                 "threshold=" + std::to_string(mfa_budget_threshold()) +
                                     " window_secs=" + std::to_string(mfa_budget_window()))) {
        spdlog::error("audit emission FAILED for auth.mfa.lockout.applied user='{}'", username);
    }
    emit_event("auth.mfa.lockout.applied", req,
               {{"source_ip", req.remote_addr}, {"username", username}}, {}, Severity::kWarn);
    if (auto* m = auth_mgr_.metrics_registry())
        m->counter("yuzu_auth_mfa_lockout_applied_total").increment();
}

void AuthRoutes::mfa_budget_refund(const std::string& username) {
    if (auto* db = auth_mgr_.auth_db_ptr()) {
        // A failed refund errs toward counting (the reservation stays spent): logged, not fatal.
        if (auto rf = db->refund_mfa_attempt(username, mfa_budget_threshold()); !rf)
            spdlog::warn("refund_mfa_attempt failed for '{}': error={} (attempt stays counted)",
                         username, static_cast<int>(rf.error()));
    }
}

PasswordVerifyFn AuthRoutes::password_change_verify_fn() {
    return [this](const std::string& username, const std::string& password,
                  const httplib::Request& req) -> PasswordCheckResult {
        PasswordCheckOptions opts;
        // Mirror /login's sso-only break-glass exemption (see its comment): the
        // escape-hatch account must not be lockable through this route either.
        opts.lockout_exempt = cfg_.auth_mode == "sso-only" && !cfg_.break_glass_user.empty() &&
                              username == cfg_.break_glass_user;
        // #5342 Gate 7 (C8): the SAME hardened-mode gate /login runs, at the
        // same point (before any PBKDF2 slot and before the lockout reservation). Under
        // sso-only only an ARMED break-glass account may have its password
        // evaluated; once disarmed, a still-live break-glass session cannot
        // use this route as a guessing oracle (no PBKDF2) or to lock the
        // account (no reservation, no lockout write). The route answers kGateRejected
        // with 403 sso_only_local_disabled; this lambda writes nothing.
        opts.pre_verify_gate = [this, &username]() {
            return sso_only_local_password_gate(username).admits_password_evaluation();
        };
        opts.metric_route = "password_change";
        opts.cleared_detail = "reset_on_password_change";
        return verify_password_with_lockout(username, password, req, opts);
    };
}

void AuthRoutes::count_arm_gate(const char* result) {
    if (auto* m = auth_mgr_.metrics_registry())
        m->counter("yuzu_auth_break_glass_arm_gate_total", {{"result", result}}).increment();
}

// The MFA step's second re-check reads the arm state ITSELF. It runs after a code was verified
// (for a recovery code: consumed), so it must not be refused because another request holds the
// shared refresh or because the shared cache is old. It is reached only by a caller holding the
// password and a valid second factor, so it cannot be driven by a flood. Because this read can
// overlap the shared refresher's, everything it writes to shared state is on the refusing side:
//  - it NEVER writes the armed cache (no other request is told "armed" by it);
//  - "not armed" drops the cache (the next caller reads again) and records the last-not-armed
//    time as the END of this read, never earlier than what is already recorded;
//  - "armed" records only the arm id (so a transient answer after a re-arm carries the new window);
//  - a failed read, or an armed read older than the cap, writes NOTHING.
// The two "last" facts are copied into the answer AFTER the read, under the mutex, so a
// not-armed read another request recorded while this one was in flight is in the answer.
void AuthRoutes::note_arm_read_outcome(bool ok) {
    if (ok) {
        bg_arm_read_failing_.store(false);
        return;
    }
    // Every sso-only /login can now reach this, so a database outage must not become a log flood:
    // one line when reads start failing, then at most one per kArmReadWarnInterval. The text is a
    // constant. (The counter yuzu_auth_break_glass_arm_gate_total{result} still counts every one.)
    const auto now_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(arm_clock_now().time_since_epoch())
            .count();
    const bool was_failing = bg_arm_read_failing_.exchange(true);
    auto last = bg_arm_last_warn_ms_.load();
    const bool due =
        !was_failing ||
        (now_ms - last >= std::chrono::duration_cast<std::chrono::milliseconds>(kArmReadWarnInterval).count() &&
         bg_arm_last_warn_ms_.compare_exchange_strong(last, now_ms));
    if (!due)
        return;
    bg_arm_last_warn_ms_.store(now_ms);
    ++bg_arm_warns_emitted_;
    spdlog::warn("break-glass arm-state read failed; the arm state is unknown and the gate "
                 "admits nothing on it until a read succeeds");
}

SsoOnlyGateResult AuthRoutes::break_glass_arm_own_read(const std::string& username) {
    SsoOnlyGateResult out;
    std::function<BreakGlassArmRead(const std::string&)> hook;
    {
        std::lock_guard lk(bg_arm_mu_);
        hook = bg_arm_read_hook_for_test_;
    }
    BreakGlassArmRead read;
    read.ok = false;
    const auto started = arm_clock_now(); // BEFORE the read (see the gate)
    if (hook) {
        read = hook(username);
    } else if (auto* db = auth_mgr_.auth_db_ptr()) {
        if (auto bg = db->break_glass_status(username)) {
            read.ok = true;
            read.armed = bg->armed;
            read.armed_until = bg->armed_until;
            read.remaining_ms = bg->remaining_ms;
        }
    }
    const auto finished = arm_clock_now();
    const auto deadline = started + std::chrono::milliseconds(read.remaining_ms);
    const bool armed_now = read.ok && read.armed && read.remaining_ms > 0 && finished < deadline;
    const bool too_old = armed_now && !arm_observation_fresh(started, finished);
    note_arm_read_outcome(read.ok);
    {
        std::lock_guard lk(bg_arm_mu_);
        if (read.ok && !armed_now) {
            bg_arm_valid_ = false;
            if (!bg_last_not_armed_at_ || *bg_last_not_armed_at_ < finished)
                bg_last_not_armed_at_ = finished;
        } else if (armed_now && !too_old) {
            bg_last_armed_id_ = read.armed_until;
        }
        out.arm_id = bg_last_armed_id_;
        out.last_not_armed_at = bg_last_not_armed_at_;
    }
    if (!read.ok) {
        out.state = SsoOnlyLocalGate::kTransient;
        out.cause = SsoOnlyTransientCause::kReadFailed;
        count_arm_gate("read_failed");
        return out;
    }
    if (too_old) {
        out.state = SsoOnlyLocalGate::kTransient;
        out.cause = SsoOnlyTransientCause::kStaleRead;
        count_arm_gate("stale_read");
        return out;
    }
    if (armed_now) {
        out.state = SsoOnlyLocalGate::kBreakGlassArmed;
        out.arm_id = read.armed_until;
        out.deadline = deadline;
        out.read_at = started;
        return out;
    }
    out.state = SsoOnlyLocalGate::kRefused;
    out.why = read.armed_until.empty() ? SsoOnlyRefusedWhy::kDisarmed : SsoOnlyRefusedWhy::kWindowEnded;
    return out;
}

SsoOnlyGateResult AuthRoutes::sso_only_local_password_gate(const std::string& username,
                                                           SsoOnlyArmRead read_mode) {
    SsoOnlyGateResult out;
    if (cfg_.auth_mode != "sso-only") {
        out.state = SsoOnlyLocalGate::kOpen;
        return out;
    }
    if (cfg_.break_glass_user.empty())
        return out; // kRefused / kNotBreakGlass: no break-glass account, so no read at all
    if (read_mode == SsoOnlyArmRead::kOwnFreshRead) {
        // Only the MFA step's second re-check, reached with a break-glass pending entry.
        if (username != cfg_.break_glass_user)
            return out;
        return break_glass_arm_own_read(username);
    }
    // #8632 Step A: EVERY sso-only request, whatever name it submitted, runs the same shared
    // refresh on the CONFIGURED break-glass name, so the work done does not depend on the
    // submitted name (the first request after each cache expiry pays the read, whichever name it
    // carries). Any other name is then answered kNotBreakGlass; nothing name-dependent is read
    // or written for it, and it never gets the transient answer (its wire answer is the same
    // generic 401 either way). A residual remains: an armed break-glass name then hashes
    // (PBKDF2, ~100 ms) and other names do not.
    SsoOnlyGateResult shared = break_glass_arm_shared_gate();
    if (username != cfg_.break_glass_user)
        return out;
    return shared;
}

SsoOnlyGateResult AuthRoutes::break_glass_arm_shared_gate() {
    SsoOnlyGateResult out;
    const std::string& username = cfg_.break_glass_user; // never the submitted name
    // The arm state is a database read, and this gate runs for EVERY sso-only request, before
    // any slot. So the answer is cached and refreshed by ONE
    // request at a time (single flight); every other request is answered at once. The gate
    // FAILS CLOSED and says which kind of answer it gives:
    //  - kBreakGlassArmed only from a read that said armed, while the cache is younger than
    //    kBreakGlassArmCacheTtl, the LOCAL monotonic deadline derived from the database clock's
    //    remaining arm time has not passed (never the replica's wall clock), AND the read
    //    STARTED at most kArmSnapshotMaxAge ago (the cap; it holds for a cache hit and for this
    //    call's own read, however long that read took);
    //  - kRefused only for a definitive answer: a read that said not armed, or the local
    //    deadline passing (an arm window that ends is enforced locally with no refresh at all);
    //  - kTransient when the arm state could not be established: a refresh is in flight and the
    //    cache is older than the TTL (refresh_busy), the bounded read failed or there is no auth
    //    store (read_failed), or an armed read is older than the cap (stale_read). A transient
    //    answer is never cached and is never recorded as "not armed".
    // The refresh itself is bounded in time on a reachable database (break_glass_status caps the
    // pool acquire, the lock wait and the statement). On a dark network path the calling thread can
    // wait longer, up to the pool's tcp_user_timeout (10 s default; a no-op on macOS), and only an
    // unresponsive backend that still ACKs at the TCP level is unbounded (see #8632 UP-4 in
    // auth-architecture.md): the in-flight flag is released by RAII whenever the read returns or
    // throws, and until then the break-glass name is refused as refresh_busy (fail closed). Two facts are kept across failed reads for the MFA step's second
    // re-check: the id of the last definitive armed read and the newest "not armed" time (an
    // own read's end, a shared refresh's start; it never moves back).
    auto* metrics = auth_mgr_.metrics_registry();
    const auto count = [metrics](const char* result) {
        if (metrics)
            metrics->counter("yuzu_auth_break_glass_arm_gate_total", {{"result", result}})
                .increment();
    };
    const auto now = arm_clock_now();
    std::function<BreakGlassArmRead(const std::string&)> hook;
    std::function<void()> after_cache_miss; // test seam, empty in production
    {
        std::lock_guard lk(bg_arm_mu_);
        out.last_not_armed_at = bg_last_not_armed_at_;
        // An armed snapshot is not served once this server holds a not-armed read at or after that
        // snapshot's start: a shared refresh that began before an own read saw "not armed" can
        // finish "armed" after it. The entry is then treated as expired, and this call reads again
        // (or answers refresh_busy while another refresh is in flight).
        const bool superseded =
            bg_arm_armed_ && bg_last_not_armed_at_ && *bg_last_not_armed_at_ >= bg_arm_started_;
        if (bg_arm_valid_ && now - bg_arm_at_ < kBreakGlassArmCacheTtl && !superseded) {
            if (!bg_arm_armed_) {
                out.state = SsoOnlyLocalGate::kRefused;
                out.why = bg_arm_id_.empty() ? SsoOnlyRefusedWhy::kDisarmed
                                             : SsoOnlyRefusedWhy::kWindowEnded;
                return out;
            }
            if (now >= bg_arm_deadline_) {
                out.state = SsoOnlyLocalGate::kRefused;
                out.why = SsoOnlyRefusedWhy::kWindowEnded;
                return out;
            }
            if (!arm_observation_fresh(bg_arm_started_, now)) {
                out.state = SsoOnlyLocalGate::kTransient;
                out.cause = SsoOnlyTransientCause::kStaleRead;
                out.arm_id = bg_last_armed_id_;
                count("stale_read");
                return out;
            }
            out.state = SsoOnlyLocalGate::kBreakGlassArmed;
            out.arm_id = bg_arm_id_;
            out.deadline = bg_arm_deadline_;
            out.read_at = bg_arm_started_;
            out.read_wall_at = bg_arm_started_wall_;
            return out;
        }
        out.arm_id = bg_last_armed_id_; // what a transient answer carries
        hook = bg_arm_read_hook_for_test_;
        after_cache_miss = bg_arm_after_cache_miss_hook_for_test_;
    }
    if (after_cache_miss)
        after_cache_miss();
    bool expected = false;
    if (!bg_arm_refreshing_.compare_exchange_strong(expected, true)) {
        // A refresh is in flight and the cache is older than the TTL (a stale arm is never
        // served; this is not a "not armed" answer either). The two "last" facts are read AGAIN
        // here: between this call's cache check and now, another request may have completed a
        // whole refresh and recorded "not armed", and the MFA step's second re-check must see it.
        {
            std::lock_guard lk(bg_arm_mu_);
            out.arm_id = bg_last_armed_id_;
            out.last_not_armed_at = bg_last_not_armed_at_;
        }
        out.state = SsoOnlyLocalGate::kTransient;
        out.cause = SsoOnlyTransientCause::kRefreshBusy;
        count("refresh_busy");
        return out;
    }
    struct Done {
        std::atomic<bool>& f;
        ~Done() { f.store(false); }
    } done{bg_arm_refreshing_};
    BreakGlassArmRead read;
    read.ok = false;
    // BEFORE the read: the database snapshot it sees is at or after this instant, so the arm
    // deadline and the age of the observation both count from the conservative side.
    const auto started = arm_clock_now();
    const auto started_wall = arm_wall_clock_now(); // the same instant, for a suspend between this read and the first MFA check
    if (hook) {
        read = hook(username);
    } else if (auto* db = auth_mgr_.auth_db_ptr()) {
        if (auto bg = db->break_glass_status(username)) {
            read.ok = true;
            read.armed = bg->armed;
            read.armed_until = bg->armed_until;
            read.remaining_ms = bg->remaining_ms;
        }
    }
    const auto finished = arm_clock_now();
    const auto deadline = started + std::chrono::milliseconds(read.remaining_ms);
    const bool armed_now = read.ok && read.armed && read.remaining_ms > 0 && finished < deadline;
    note_arm_read_outcome(read.ok); // logged (rate-limited) before the lock every sso-only /login takes
    std::lock_guard lk(bg_arm_mu_);
    out.arm_id = bg_last_armed_id_;
    out.last_not_armed_at = bg_last_not_armed_at_;
    if (!read.ok) {
        // A failed read (or no auth store) caches nothing, so the next call reads again.
        bg_arm_valid_ = false;
        out.state = SsoOnlyLocalGate::kTransient;
        out.cause = SsoOnlyTransientCause::kReadFailed;
        count("read_failed");
        return out;
    }
    if (armed_now && !arm_observation_fresh(started, finished)) {
        // The read said armed but took longer than the cap: too old to honour, and not evidence
        // that the account is not armed. Treated like a failed read (nothing cached or recorded).
        bg_arm_valid_ = false;
        out.state = SsoOnlyLocalGate::kTransient;
        out.cause = SsoOnlyTransientCause::kStaleRead;
        count("stale_read");
        return out;
    }
    bg_arm_valid_ = true;
    bg_arm_armed_ = armed_now;
    bg_arm_at_ = finished;
    bg_arm_started_ = started;
    bg_arm_started_wall_ = started_wall;
    bg_arm_deadline_ = deadline;
    bg_arm_id_ = read.armed_until;
    if (armed_now) {
        bg_last_armed_id_ = read.armed_until;
        out.state = SsoOnlyLocalGate::kBreakGlassArmed;
        out.arm_id = read.armed_until;
        out.deadline = deadline;
        out.read_at = started;
        out.read_wall_at = started_wall;
        return out;
    }
    // A definitive "not armed". The last armed id is left in place on purpose. The time is this
    // read's START, and it only ever moves forward: an own read that ended later may already have
    // recorded a newer time, which a slow shared read must not lower (SG-1).
    if (!bg_last_not_armed_at_ || *bg_last_not_armed_at_ < started)
        bg_last_not_armed_at_ = started;
    out.last_not_armed_at = bg_last_not_armed_at_;
    out.state = SsoOnlyLocalGate::kRefused;
    out.why = read.armed_until.empty() ? SsoOnlyRefusedWhy::kDisarmed
                                       : SsoOnlyRefusedWhy::kWindowEnded;
    return out;
}

// ---------------------------------------------------------------------------
// Route registration
// ---------------------------------------------------------------------------

void AuthRoutes::register_routes(httplib::Server& svr) {
    // Production shim — wrap the real server in an HttplibRouteSink and
    // delegate to the sink-based overload. Same handlers, same lambdas,
    // same observable behaviour. Test code calls the sink overload
    // directly with a TestRouteSink.
    HttplibRouteSink sink(svr);
    register_routes(sink);
}

void AuthRoutes::register_routes(HttpRouteSink& sink) {
    // -- Landing and sign-in page ---------------------------------------------
    // `/home` is the one sign-in page: the form, the TOTP/enrolment steps and
    // the SSO link all live there (home_ui.cpp). It needs no session — a
    // signed-out visitor gets the form, a signed-in one the signed-in panel —
    // and it never redirects after sign-in (the user stays on Home). `next` is
    // only ever a screen key from the page's own allow-list; anything else is
    // treated as absent, so it can neither open-redirect nor echo input.
    sink.Get("/home", [this](const httplib::Request& req, httplib::Response& res) {
        static const std::string host = detect_hostname();
        home_ui::LandingView v;
        v.server_name = host;
        v.version = yuzu::kVersionString;
        if (req.has_param("next"))
            v.next = home_ui::screen_by_key(req.get_param_value("next"));
        {
            yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
            std::shared_lock oidc_lock(oidc_mu_);
            if (oidc_provider_ && oidc_provider_->is_enabled())
                v.sso_href = "/auth/oidc/start";
        }
        if (v.sso_href.empty() && saml_provider_ && saml_provider_->is_enabled())
            v.sso_href = "/auth/saml/start";
        v.mfa_note = cfg_.mfa_enforcement != "optional";
        // A visitor with no credential at all never reaches the session store: this page
        // is open to the internet, and resolving an empty token would cost a database
        // read per view.
        const bool has_credential = !extract_session_cookie(req).empty() ||
                                    !req.get_header_value("Authorization").empty() ||
                                    !req.get_header_value("X-Yuzu-Token").empty();
        if (auto session = has_credential ? resolve_session(req) : std::nullopt) {
            v.who = home_ui::SignedIn{
                .name = session->display_name.empty() ? session->username : session->display_name,
                .role = session->role == auth::Role::admin ? "Administrator" : "Viewer"};
        } else if (req.has_param("error")) {
            v.error_message = home_ui::sso_error_message(req.get_param_value("error"));
        }
        res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
        res.set_content(home_ui::render_landing(v), "text/html; charset=utf-8");
    });

    // `/login` is the address every existing redirect, bookmark and SSO error
    // bounce still uses; it forwards to the landing page, carrying only a
    // validated `next` key and a known `error` code.
    sink.Get("/login", [](const httplib::Request& req, httplib::Response& res) {
        std::string location = "/home";
        char sep = '?';
        if (req.has_param("next")) {
            if (const auto* s = home_ui::screen_by_key(req.get_param_value("next"))) {
                location += sep;
                location += "next=";
                location += s->key;
                sep = '&';
            }
        }
        if (req.has_param("error")) {
            const std::string code = req.get_param_value("error");
            for (std::string_view known : {"sso_denied", "sso_failed", "sso_invalid", "saml"}) {
                if (code == known) {
                    location += sep;
                    location += "error=";
                    location += code;
                    break;
                }
            }
        }
        res.set_redirect(location);
    });

    sink.Post("/login", [this](const httplib::Request& req, httplib::Response& res) {
        auto username = extract_form_value(req.body, "username");
        auto password = extract_form_value(req.body, "password");
        // #8307: the cookie's bucket alone admits only a request naming the cookie's account.
        if (take_device_only_admission() && refuse_device_only(req, res, username))
            return;

        // The configured break-glass account is EXEMPT from failed-login lockout
        // while in hardened mode (governance Hermes-F / UP-13 / security-LOW): the
        // lockout reservation runs first, so without this an attacker who learns the
        // break-glass username could spray wrong passwords to keep `locked_until`
        // armed and render the escape hatch unreachable during the exact IdP
        // outage it exists for — a denial of *availability* of the recovery path.
        // The exemption is safe because (a) the account still requires a second
        // factor (MFA is mandatory, enforced fail-closed at boot + login), so a
        // guessed password alone grants nothing; (b) while UN-armed the password
        // is never even evaluated (the sso-only gate rejects before
        // verify_password), so brute-force is only possible inside the operator's
        // own armed window; and (c) per-IP `login_rate_limit` still throttles.
        // Every wrong-password attempt is still audited as `auth.login_failed`,
        // so brute-force activity remains visible — we drop the *lock*, not the
        // evidence. Scoped to sso-only so the account keeps normal lockout in
        // standard mode.
        const bool break_glass_lockout_exempt = cfg_.auth_mode == "sso-only" &&
                                                !cfg_.break_glass_user.empty() &&
                                                username == cfg_.break_glass_user;

        // #5342: the lockout-critical section ([sso-only gate] → PBKDF2 slot →
        // reserve → verify_password → refund) lives in verify_password_with_lockout, shared with the
        // self-service password change so the two can never drift. This route
        // keeps every response shape: the gate and failure-evidence callbacks
        // below run INSIDE the helper at exactly the points they always ran.
        bool break_glass_login = false;
        PasswordCheckOptions check_opts;
        check_opts.lockout_exempt = break_glass_lockout_exempt;
        // ── Hardened mode: local-password login disabled (SOC 2 CC6.3) ───
        // Under --auth-mode=sso-only the local-password path is closed
        // fleet-wide; only SSO (OIDC /auth/callback or SAML /saml/acs, both
        // untouched) mints a session. The single configured break-glass account is exempt ONLY
        // while armed — an out-of-band host operator ran --break-glass-arm
        // within the window. A non-exempt or un-armed attempt is rejected with
        // the SAME generic 401 as a bad password (no "disabled"/"sso-only"
        // wording, no Retry-After), so status, body and headers do not tell them apart. A busy
        // break-glass lane is answered with the same generic 401 (below), so the status does
        // not depend on the name either.
        // #8632 Step A: the arm-state read is no longer name-dependent. EVERY sso-only /login
        // request, whatever name it submits, goes through the same shared refresh of the
        // CONFIGURED break-glass user's arm state (1 s cache, single flight): whichever request
        // arrives first after a cache expiry pays the read, and the name does not predict who
        // pays. The cost is that any anonymous /login can now trigger that read, and so can see
        // the refresh_busy refusal without knowing the name (bounded by the single flight and
        // the cache; the refusal is the same generic 401).
        // RESIDUAL, NOT closed: during an arm window the armed break-glass name hashes
        // (PBKDF2, ~100 ms) while every other name is refused without hashing, so timing can
        // still reveal that the break-glass account is armed (and that the deployment is in
        // sso-only mode). It discloses at most "armed"/"mode", never a credential (the attacker
        // still needs the password AND a second factor). A dummy PBKDF2 for the rejected names
        // was DELIBERATELY NOT added: it cannot reach equal work (the lane/status differences
        // would create a name oracle of their own), and it would re-introduce the PBKDF2-cost
        // amplification DoS the skip exists to avoid (and the #8307 slot starvation). Same
        // trade-off the shipped lockout reservation already makes (see docs/auth-architecture.md
        // "Account lockout").
        // Runs inside verify_password_with_lockout BEFORE any PBKDF2 slot is taken and BEFORE
        // the lockout reservation (a refused attempt never hashes, so it never needs a slot;
        // the 401 is the same generic body either way).
        // The arm-state decision itself is the shared, response-free
        // sso_only_local_password_gate (#5342 Gate 7, C8 — the self-service
        // password change runs the SAME gate); the 401, metric and log line
        // below stay HERE, at the /login site.
        check_opts.pre_verify_gate = [&]() -> bool {
            const auto gate = sso_only_local_password_gate(username);
            if (gate.state == SsoOnlyLocalGate::kOpen)
                return true;
            // Not open, so the one admit set leaves exactly "armed": a definitive refusal and
            // an unreadable arm state are both refused below.
            break_glass_login = gate.admits_password_evaluation();
            if (!break_glass_login) {
                res.status = 401;
                res.set_content(detail::a4_error(res, "Invalid username or password"),
                                "application/json");
                // Governance UP-2: metric + rate-limited log, NOT a per-attempt
                // audit row. sso-only rejects EVERY local login and this path
                // never feeds lockout, so a per-attempt `audit_log` would let a
                // credential-stuffing spray grow audit.db without bound — the
                // exact amplification the lockout *blocked* path deliberately
                // avoids (metric-only there too). CC6.3 evidence is the boot
                // posture banner + this counter. The bounded {target} label
                // (break_glass|other — cardinality 2) flags probing of the
                // break-glass account itself for SIEM alerting without a row per
                // attempt. The per-IP login_rate_limit bounds the log rate.
                const bool probed_break_glass =
                    !cfg_.break_glass_user.empty() && username == cfg_.break_glass_user;
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_local_disabled_total",
                               {{"target", probed_break_glass ? "break_glass" : "other"}})
                        .increment();
                }
                spdlog::warn("Local-password login blocked (auth-mode=sso-only){} from source {}",
                             !probed_break_glass ? ""
                             : gate.state == SsoOnlyLocalGate::kTransient
                                 ? " [break-glass account, arm state unreadable]"
                                 : " [break-glass account, not armed]",
                             req.remote_addr);
                return false;
            }
            // break_glass_login stays true → the success audit + metric + warn
            // fire only AFTER verify_password below confirms the credential, so a
            // wrong-password attempt against the armed account audits as a normal
            // auth.login_failed (the break-glass account keeps no lockout counter), never a spurious
            // "ok" break-glass row.
            return true;
        };
        // Route-specific failure evidence, written BEFORE the helper's lockout
        // accounting (so `auth.login_failed` precedes any threshold-crossing
        // `auth.lockout.applied` row, as it always has). The lockout-exempt
        // break-glass account still gets this row — evidence kept, lock dropped.
        check_opts.on_bad_credential = [&]() {
            res.status = 401;
            res.set_content(detail::a4_error(res, "Invalid username or password"),
                            "application/json");
            audit_log(req, "auth.login_failed", "error", "User", username);
            emit_event("auth.login_failed", req,
                       {{"source_ip", req.remote_addr}, {"username", username}}, {},
                       Severity::kWarn);
        };

        const auto check = verify_password_with_lockout(username, password, req, check_opts);
        switch (check.outcome) {
        case PasswordCheckOutcome::kVerified:
            break;
        case PasswordCheckOutcome::kLocked:
            // SAME generic 401 as a bad password (no Retry-After, no "locked"
            // wording) — not a username-enumeration / lock-state oracle. The
            // metric + log line were emitted by the helper.
            res.status = 401;
            res.set_content(detail::a4_error(res, "Invalid username or password"),
                            "application/json");
            return;
        case PasswordCheckOutcome::kBusy:
            if (break_glass_lockout_exempt) {
                // The break-glass lane refused (a second request from this address or a full
                // lane): answer the SAME generic 401 as a bad password, so the answer does not
                // depend on whether the name is the break-glass user (no name oracle). The
                // refusal is counted in yuzu_auth_pbkdf2_budget_rejected_total{class="break_glass"}.
                res.status = 401;
                res.set_content(detail::a4_error(res, "Invalid username or password"),
                                "application/json");
                return;
            }
            refuse_pbkdf2_busy(res);
            return;
        case PasswordCheckOutcome::kGateRejected:
            return; // the sso-only gate above wrote the 401
        case PasswordCheckOutcome::kBadCredential:
            return; // on_bad_credential wrote the 401 + auth.login_failed
        case PasswordCheckOutcome::kTransient:
            // #5342 Gate 7 (sec-3): the password could not be VERIFIED (auth
            // store read failed, or the credential changed mid-verify). Same
            // retryable 503 as below — but no auth.login_failed row and no
            // lockout strike were written (the helper skipped both), because
            // nothing was guessed. Previously this answered the ordinary 401
            // and counted a strike, so a store blip could lock a legitimate
            // user out.
            [[fallthrough]];
        case PasswordCheckOutcome::kStoreUnavailable:
            // ★ Hermes p2 MEDIUM: the lockout counter could not be persisted
            // (PG outage) — refuse fail-closed with a 503 rather than return
            // the already-built 401, which would be an UNcounted attempt and
            // let a password-spray brute-force unlimited tries while the store
            // is degraded. #2396: honest backoff hint (header + A4-style body
            // field); the reason-labelled degrade counters were bumped by the
            // helper. Does NOT change the fail-closed decision.
            res.status = 503;
            res.set_header("Retry-After", "2");
            res.set_content(detail::a4_error(res, "authentication store is temporarily unavailable",
                                             {.retry_after_ms = 2000}),
                            "application/json");
            return;
        }
        const auto role_opt = check.role;
        // #5342 Gate 7 (B4): the stored hash this password was verified
        // against, carried to every mint below (directly, or on the pending
        // entry across the MFA round trip) so a credential change landing in
        // between denies the mint.
        const std::string& verified_hash_hex = check.verified_hash_hex;
        if (!role_opt) {
            // Unreachable: kVerified always carries the role. Defensive, but
            // never an empty 200 that a client could read as a login success.
            spdlog::error("POST /login: verified credential carried no role");
            res.status = 500;
            res.set_content(detail::a4_error(res, "internal error"), "application/json");
            return;
        }

        // (Break-glass success evidence is emitted further down, AFTER the UP-1
        // hard-deny — so an un-enrolled armed break-glass user that proved its
        // password gets ONLY the `auth.breakglass.denied` row, never a
        // contradictory `login`-then-`denied` pair.)

        // Decide whether this user must complete a TOTP challenge before we
        // mint a real session. ★ SECURITY (architect BLOCK, Postgres
        // migration): `mfa_status` is now TRI-STATE — a store/decrypt
        // failure (`SecretUnavailable`/`QueryFailed`) MUST NEVER collapse to
        // "not enrolled". Doing so would let a PG/KEK outage silently strip
        // an enrolled privileged account of its second factor and fall
        // through to the password-only session mint below. Only a genuine
        // `Ok{enrolled=false}` may skip MFA; every error arm fails CLOSED
        // (503, no session minted) here — if AuthDB itself is not
        // configured at all (db == nullptr; legacy/degraded deployments),
        // that is unchanged fail-open-to-not-enrolled, matching every other
        // "AuthDB unavailable" site in this file (there is no store to be
        // wrong about).
        bool mfa_enrolled = false;
        if (auto* db = auth_mgr_.auth_db_ptr()) {
            auto status = db->mfa_status(username);
            if (status) {
                mfa_enrolled = status->enrolled;
            } else {
                res.status = 503;
                res.set_header("Retry-After", "2"); // #2396 honest backoff hint
                res.set_content(
                    detail::a4_error(res, "authentication store is temporarily unavailable",
                                     {.retry_after_ms = 2000}),
                    "application/json");
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_secret_unavailable_total", {{"route", "login"}})
                        .increment();
                    // #2396: reason-labelled sibling of the counter above so a
                    // transient pool-acquire retry-storm is distinguishable
                    // from a uniform secret/query outage (#2401). Gated on
                    // is_store_unavailable so a non-store error reaching this
                    // fail-closed else (e.g. a UserNotFound row-vanished race)
                    // is never mislabelled with a store-degrade reason.
                    if (is_store_unavailable(status.error())) {
                        m->counter("yuzu_auth_read_degrade_total",
                                   {{"route", "login"}, {"reason", degrade_reason(status.error())}})
                            .increment();
                    }
                }
                audit_log_for_principal(
                    req, "mfa.status.unavailable", "error", username,
                    auth::role_to_string(*role_opt), "User", username,
                    status.error() == AuthDBError::SecretUnavailable
                        ? "mfa_status: secret unavailable (fail-closed, no session minted)"
                        : "mfa_status: query failed (fail-closed, no session minted)");
                emit_event("mfa.status.unavailable", req,
                           {{"source_ip", req.remote_addr}, {"username", username}}, {},
                           Severity::kCritical);
                spdlog::error("mfa_status failed for '{}' (error={}) — refusing login "
                              "(fail-closed, architect BLOCK)",
                              ::yuzu::log_key_token(username), static_cast<int>(status.error()));
                return;
            }
        }

        // Governance UP-1 (BLOCKING fix). A break-glass login requires an
        // EXISTING enrolled second factor. The boot guard refuses to start
        // sso-only with an MFA-less break-glass user, so this only trips in the
        // narrow race where MFA was cleared out-of-band (e.g. --mfa-reset) after
        // boot. HARD-DENY here rather than fall through to the enrollment branch
        // below: enrollment would reveal a fresh provisional TOTP secret to
        // whoever proved the password and let them self-enrol and complete the
        // login — i.e. a password-only adversary would break the glass with no
        // real second factor, defeating CC6.6. Fail closed; re-enrolment of the
        // break-glass account is a deliberate out-of-band operation.
        if (break_glass_login && !mfa_enrolled) {
            res.status = 403;
            // A4 error envelope (review #1735 MEDIUM): correlation_id so an
            // agentic worker can tie this 403 to its auth.breakglass.denied audit
            // row, plus a remediation hint. Uses the canonical detail::error_json_a4
            // (the local a4_denial omits the remediation field). No retry_after_ms
            // — re-enrolling a second factor is a manual out-of-band operation,
            // not a timed backoff. (Unlike the sso-only LOCAL-disabled 401, this
            // 403 is already a distinct status, so enriching it is not an
            // enumeration oracle.)
            std::string cid = res.get_header_value("X-Correlation-Id");
            if (cid.empty()) {
                cid = detail::make_correlation_id();
                res.set_header("X-Correlation-Id", cid);
            }
            res.set_content(
                detail::error_json_a4(
                    403, "break-glass account requires an enrolled second factor", cid,
                    "the break-glass account has no enrolled second factor, and no admin can "
                    "enroll it on its behalf. Recover by restarting with --auth-mode=standard, "
                    "enrolling as the break-glass account, then restoring sso-only; standard "
                    "mode re-enables local-password login for every account. Full sequence: "
                    "docs/ops-runbooks/auth-db-recovery.md (break-glass section)"),
                "application/json");
            audit_log_for_principal(
                req, "auth.breakglass.denied", "denied", username,
                auth::role_to_string(*role_opt), "User", username,
                "break-glass login refused: no MFA enrolled (enrollment not offered — see the "
                "break-glass section of docs/ops-runbooks/auth-db-recovery.md)");
            emit_event("auth.breakglass.denied", req,
                       {{"source_ip", req.remote_addr}, {"username", username}}, {},
                       Severity::kCritical);
            spdlog::error("BREAK-GLASS login DENIED for '{}' (source {}): no MFA enrolled — "
                          "refusing to offer enrollment (would defeat the second factor). "
                          "Re-enroll it per the break-glass section of "
                          "docs/ops-runbooks/auth-db-recovery.md.",
                          ::yuzu::log_key_token(username), req.remote_addr);
            return;
        }

        // Break-glass password accepted AND an enrolled second factor exists
        // (the UP-1 hard-deny above returned otherwise). Loud + audited evidence
        // (SOC 2 CC6.6): a CRITICAL row + metric + log so an auditor/SIEM sees
        // every break-glass use. `result=ok` here means "password accepted" —
        // the `detail` is explicit that no session is minted yet (the mandatory
        // TOTP challenge below still runs); correlate with the subsequent
        // `auth.login` mint by principal + time.
        if (break_glass_login) {
            audit_log_for_principal(req, "auth.breakglass.login", "ok", username,
                                    auth::role_to_string(*role_opt), "User", username,
                                    "break-glass password accepted under auth-mode=sso-only; "
                                    "second factor still required before a session is minted");
            emit_event("auth.breakglass.login", req,
                       {{"source_ip", req.remote_addr}, {"username", username}}, {},
                       Severity::kCritical);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_break_glass_login_total").increment();
            }
            spdlog::warn("BREAK-GLASS login proceeding for '{}' (source {}) under "
                         "auth-mode=sso-only — a second factor is still required",
                         ::yuzu::log_key_token(username), req.remote_addr);
        }

        // PR3 enforcement (SOC 2 CC6.6). Under `required` (every role) or
        // `admin-only` (admins only), a user without MFA must enrol before
        // a session is minted. Reuse PR1's pending-token machinery: issue
        // a provisional TOTP secret + an enrollment-pending token and let
        // POST /login/mfa/enroll confirm the first code and complete the
        // login. No new session concept; an un-enrolled enforced user
        // never holds a cookie until they finish enrolling. (A break-glass
        // user reaching here is necessarily already enrolled — the hard-deny
        // above handled the un-enrolled case — so it falls through to the
        // enrolled TOTP challenge, never this enrollment branch.)
        const bool mfa_enforced = mfa_enforcement_protects(cfg_.mfa_enforcement, *role_opt);
        if (!mfa_enrolled && mfa_enforced) {
            auto* db = auth_mgr_.auth_db_ptr();
            if (!db) {
                // Enforcement is configured but the store that holds TOTP
                // secrets is unavailable, so MFA can be neither enrolled
                // nor verified. Fail CLOSED — minting an unprotected
                // session here would silently defeat the control the
                // operator explicitly enabled.
                res.status = 503;
                res.set_content(
                    detail::a4_error(
                        res, "MFA enrollment is required but the authentication store is unavailable"),
                    "application/json");
                audit_log_for_principal(req, "mfa.enroll.required", "error", username,
                                        auth::role_to_string(*role_opt), "User", username,
                                        "auth_db unavailable (fail-closed)");
                spdlog::error(
                    "MFA enforcement={} but auth_db unavailable — refusing login for '{}'",
                    cfg_.mfa_enforcement, ::yuzu::log_key_token(username));
                return;
            }
            // #5342 Gate 8 (F4): anchor the provisional secret to the hash this
            // password was PROVEN against — a credential change committed since
            // (or while the mint waited on its row lock) refuses before any
            // reveal or write.
            auto init = db->mfa_init_enrollment(username, "Yuzu", verified_hash_hex);
            if (!init && init.error() == AuthDBError::CredentialChanged) {
                // The SAME uniform 401 as a wrong password (no oracle: the
                // caller proved a password that is no longer the account's);
                // the truth is in the audit detail. Nothing was revealed or
                // written, and no pending token was issued.
                res.status = 401;
                res.set_content(detail::a4_error(res, "Invalid username or password"),
                                "application/json");
                record_enroll_credential_changed(req, username, *role_opt);
                return;
            }
            if (!init) {
                // ★ SECURITY (architect BLOCK): a decrypt/store failure while
                // (re-)revealing a provisional secret is 503, fail-closed —
                // never a generic 500 that could be confused with a
                // harmless one-off. No session is minted either way.
                const bool store_unavailable = is_store_unavailable(init.error());
                // #6995: a CSPRNG fault is still a fail-closed 503, but no query FAILED, so it is
                // counted in yuzu_secure_random_failure_total and NOT in the store-outage
                // counters below. The response itself (503, Retry-After: 2, retry_after_ms) is
                // deliberately UNCHANGED from #4763 so callers see no new status or header; the
                // 2 s hint is store-derived and is not tuned for a possibly persistent fault.
                const bool entropy_unavailable = is_entropy_failure(init.error());
                res.status = store_unavailable ? 503 : 500;
                if (store_unavailable)
                    res.set_header("Retry-After", "2"); // #2396 honest backoff hint (503 only)
                res.set_content(
                    store_unavailable
                        ? detail::a4_error(res, "authentication store is temporarily unavailable",
                                           {.retry_after_ms = 2000})
                        : detail::a4_error(res, "Could not initiate MFA enrollment"),
                    "application/json");
                if (entropy_unavailable) {
                    mfa_entropy::count(auth_mgr_.metrics_registry(), mfa_entropy::kSiteEnroll);
                } else if (store_unavailable) {
                    if (auto* m = auth_mgr_.metrics_registry()) {
                        m->counter("yuzu_auth_secret_unavailable_total", {{"route", "login"}})
                            .increment();
                        // #2396 reason-labelled sibling (#2401).
                        m->counter(
                             "yuzu_auth_read_degrade_total",
                             {{"route", "login"}, {"reason", degrade_reason(init.error())}})
                            .increment();
                    }
                }
                audit_log_for_principal(req, "mfa.enroll.required", "error", username,
                                        auth::role_to_string(*role_opt), "User", username,
                                        entropy_unavailable
                                            ? "csprng_unavailable: mfa_enroll (mfa_init_enrollment, "
                                              "fail-closed)"
                                        : store_unavailable
                                            ? "mfa_init_enrollment: secret/store unavailable "
                                              "(fail-closed)"
                                            : "mfa_init_enrollment failed");
                return;
            }
            auto pending_token =
                auth::AuthManager::bytes_to_hex(auth::AuthManager::random_bytes(32));
            bool at_capacity = false;
            {
                std::lock_guard lock(mfa_pending_mu_);
                reap_mfa_pending_locked();
                if (mfa_pending_.size() >= mfa_pending_cap_) {
                    at_capacity = true; // load-shed (Hermes H-2)
                } else {
                    MfaPending entry;
                    entry.username = username;
                    entry.role = *role_opt;
                    entry.hash_hex = verified_hash_hex;
                    entry.kind = PendingKind::enrollment;
                    entry.expires_at = std::chrono::steady_clock::now() +
                                       std::chrono::seconds(cfg_.mfa_login_pending_secs);
                    mfa_pending_[pending_token] = std::move(entry);
                }
            }
            if (at_capacity) {
                res.status = 503;
                res.set_content(
                    detail::a4_error(res, "too many pending authentications, retry shortly"),
                    "application/json");
                // Observable load-shed (governance sec-MED / UP-D3): a
                // counter for alerting + a (per-event, not audit) warn.
                // Deliberately NOT an audit row — a flood would amplify
                // audit writes; the counter is the aggregated signal.
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_mfa_pending_load_shed_total", {{"kind", "enrollment"}})
                        .increment();
                }
                spdlog::warn("MFA pending-token map at capacity ({}) — shedding enrollment "
                             "challenge for source {}",
                             mfa_pending_cap_, req.remote_addr);
                return;
            }
            res.status = 202;
            // The provisional secret is revealed exactly once here — the
            // caller already proved the password, the same trust level as
            // the Settings-page enrollment reveal. POST /login/mfa/enroll
            // never re-reveals it on a failed confirm.
            nlohmann::json body = {{"status", "mfa_enrollment_required"},
                                   {"mfa_pending_token", pending_token},
                                   {"otpauth_uri", init->otpauth_uri},
                                   {"secret_base32", init->secret_base32},
                                   // Server-rendered inline SVG QR (#1232). May be
                                   // "" on encode failure → the form falls back to
                                   // the textual secret.
                                   {"qr_svg", otpauth_qr_svg(init->otpauth_uri)},
                                   {"expires_in", cfg_.mfa_login_pending_secs}};
            res.set_content(body.dump(), "application/json");
            audit_log_for_principal(req, "mfa.enroll.required", "ok", username,
                                    auth::role_to_string(*role_opt), "User", username,
                                    "enforcement=" + cfg_.mfa_enforcement);
            emit_event("mfa.enroll.required", req,
                       {{"source_ip", req.remote_addr}, {"username", username}});
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_mfa_challenges_issued_total").increment();
                std::lock_guard lock(mfa_pending_mu_);
                m->gauge("yuzu_auth_mfa_pending_tokens")
                    .set(static_cast<double>(mfa_pending_.size()));
            }
            return;
        }

        if (!mfa_enrolled) {
            auto token = auth_mgr_.create_local_session(username, *role_opt, verified_hash_hex);
            if (token.empty()) {
                // #4107 Gate 8 finding (security-guardian): create_local_
                // session's empty-token sentinel (durable-persist failure,
                // OR - since this branch's #4107 fix - a post-mint role-
                // recheck denial) was previously UNCHECKED here: the route
                // still set a garbage Set-Cookie, reported 200 "ok", and
                // audited a fictional successful admin-role login. Neither
                // failure mode is distinguishable from the caller side
                // without a structural return-type change (tracked as a
                // follow-up) - the audit reason below deliberately does NOT
                // assert which of the two fired (cpp-expert Gate 8: an
                // earlier draft asserted post_mint_recheck=true
                // unconditionally, which is false audit evidence on an
                // ordinary persist failure). Same 401 body as this route's
                // other failure branches (no oracle on which credential/
                // state step failed).
                res.status = 401;
                res.set_content(detail::a4_error(res, "Invalid username or password"),
                                "application/json");
                audit_log_for_principal(req, "auth.login", "failure", username,
                                        auth::role_to_string(*role_opt), "User", username,
                                        "reason=session_mint_failed;cause=undifferentiated");
                emit_event("auth.login", req,
                           {{"source_ip", req.remote_addr},
                            {"username", username},
                            {"auth_method", "password"},
                            {"user_agent", req.get_header_value("User-Agent")}},
                           {}, Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_login_session_mint_denied_total").increment();
                }
                return;
            }
            mark_login_source_known(username, verified_hash_hex, req);
            res.set_header("Set-Cookie", "yuzu_session=" + token + session_cookie_attrs());
            issue_device_cookie(res, username, verified_hash_hex);
            res.set_content(R"({"status":"ok"})", "application/json");
            // Mint-time audit row uses the explicit-principal helper —
            // request has no session cookie yet so the default
            // resolve_session-based path would leave `principal` empty
            // (consistency B3). target_type follows the
            // observability-conventions.md PascalCase convention; result
            // uses the spec's "ok"/"error" vocabulary.
            audit_log_for_principal(req, "auth.login", "ok", username,
                                    auth::role_to_string(*role_opt), "User", username);
            emit_event("auth.login", req,
                       {{"source_ip", req.remote_addr},
                        {"username", username},
                        {"auth_method", "password"},
                        {"user_agent", req.get_header_value("User-Agent")}});
            return;
        }

        // User has TOTP enrolled — issue an opaque short-lived pending
        // token and require POST /login/mfa to complete.
        auto pending_token =
            auth::AuthManager::bytes_to_hex(auth::AuthManager::random_bytes(32));
        bool challenge_at_capacity = false;
        {
            std::lock_guard lock(mfa_pending_mu_);
            reap_mfa_pending_locked();
            if (mfa_pending_.size() >= mfa_pending_cap_) {
                challenge_at_capacity = true; // load-shed (Hermes H-2)
            } else {
                MfaPending entry;
                entry.username = username;
                entry.role = *role_opt;
                entry.hash_hex = verified_hash_hex;
                entry.break_glass = break_glass_login;
                entry.expires_at = std::chrono::steady_clock::now() +
                                   std::chrono::seconds(cfg_.mfa_login_pending_secs);
                mfa_pending_[pending_token] = std::move(entry);
            }
        }
        if (challenge_at_capacity) {
            res.status = 503;
            res.set_content(
                detail::a4_error(res, "too many pending authentications, retry shortly"),
                "application/json");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_mfa_pending_load_shed_total", {{"kind", "challenge"}})
                    .increment();
            }
            spdlog::warn("MFA pending-token map at capacity ({}) — shedding login challenge for "
                         "source {}",
                         mfa_pending_cap_, req.remote_addr);
            return;
        }
        res.status = 202;
        nlohmann::json body = {{"status", "mfa_required"},
                               {"mfa_pending_token", pending_token},
                               {"expires_in", cfg_.mfa_login_pending_secs}};
        res.set_content(body.dump(), "application/json");
        audit_log_for_principal(req, "mfa.login.required", "ok", username,
                                auth::role_to_string(*role_opt), "User", username);
        emit_event("mfa.login.required", req,
                   {{"source_ip", req.remote_addr}, {"username", username}});
        if (auto* m = auth_mgr_.metrics_registry()) {
            m->counter("yuzu_auth_mfa_challenges_issued_total").increment();
            std::lock_guard lock(mfa_pending_mu_);
            m->gauge("yuzu_auth_mfa_pending_tokens")
                .set(static_cast<double>(mfa_pending_.size()));
        }
    });

    sink.Post("/login/mfa", [this](const httplib::Request& req, httplib::Response& res) {
        // Single error message regardless of failure mode (token-invalid
        // vs code-rejected vs attempts-exhausted) — distinguishing them
        // on the wire gives an attacker a token-validity oracle. The
        // discriminator lives in the audit `detail` column only
        // (Gate 4 consistency N1 + security oracle). `kFailureBody(res)`
        // (not a compile-time constant) so each 401 mints its own
        // correlation id.
        auto kFailureBody = [](httplib::Response& r) {
            return detail::a4_error(r, "Invalid verification code");
        };

        auto pending = extract_form_value(req.body, "mfa_pending_token");
        auto code = extract_form_value(req.body, "code");

        // #8307: as on /login, judged on the pending login's account, BEFORE the entry is taken.
        if (take_device_only_admission()) {
            std::optional<std::string> pending_user;
            {
                std::lock_guard lock(mfa_pending_mu_);
                reap_mfa_pending_locked();
                const auto it = mfa_pending_.find(pending);
                if (it != mfa_pending_.end() && it->second.kind != PendingKind::enrollment &&
                    !it->second.break_glass)
                    pending_user = it->second.username;
            }
            if (refuse_device_only(req, res, pending_user))
                return;
        }

        // Look up + atomically take ownership of the entry under the
        // lock — without the move, two concurrent submits with the same
        // pending token + same valid code would both succeed and mint
        // two sessions (Gate 4 happy-path B2). We extract the entry
        // here, work without the lock, and on terminal failure we
        // re-insert with the attempts counter bumped.
        MfaPending entry;
        bool found = false;
        {
            std::lock_guard lock(mfa_pending_mu_);
            reap_mfa_pending_locked();
            auto it = mfa_pending_.find(pending);
            if (it != mfa_pending_.end()) {
                entry = std::move(it->second);
                mfa_pending_.erase(it);
                found = true;
            }
        }
        if (!found) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log(req, "mfa.login.failed", "error", "User", "",
                      "pending token invalid or expired");
            emit_event("mfa.login.failed", req,
                       {{"source_ip", req.remote_addr}, {"reason", "pending_invalid"}}, {},
                       Severity::kWarn);
            return;
        }

        // Reject an enrollment-bootstrap token replayed here. The user is
        // still provisional so mfa_verify_login_code would fail regardless,
        // but an explicit guard keeps the failure audit unambiguous and
        // closes the wrong-endpoint path deterministically. The entry was
        // already consumed at lookup time, so this is terminal.
        if (entry.kind == PendingKind::enrollment) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "enrollment token used at login-challenge endpoint");
            return;
        }

        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "auth_db unavailable");
            return;
        }

        // Recovery-code verification scans PBKDF2 hashes: take the process-wide slot BEFORE the
        // lock check and the reservation, so a full budget is a 429 for locked and unlocked
        // accounts alike (no lock-state oracle), and nothing needs refunding.
        std::optional<Pbkdf2Budget::Slot> recovery_slot;
        if (!mfa_code_is_totp_shape(code)) {
            recovery_slot.emplace(acquire_pbkdf2(Pbkdf2Class::kUnauthenticated, req, "mfa_recovery",
                                                 {},
                                                 entry.break_glass ? nullptr : &entry.username));
            if (!recovery_slot->ok()) {
                // Nothing was verified or counted: give the pending token back (if still within
                // its TTL) so the Retry-After hint is honest.
                if (std::chrono::steady_clock::now() < entry.expires_at) {
                    std::lock_guard lock(mfa_pending_mu_);
                    mfa_pending_[pending] = std::move(entry);
                }
                refuse_pbkdf2_busy(res);
                return;
            }
        }
        // A break-glass login is authorised by the ARM WINDOW, not just by the password step: the
        // pending token outlives that step (mfa_login_pending_secs), so the arm state is checked
        // again here, before anything is spent, and once more before the mint. Every refusal is
        // the SAME generic 401 as any other failure here and spends nothing (no attempt counted,
        // no code verified or consumed):
        //  - a definitive "not armed" (the arm was removed or its window ended) ends the login;
        //  - an arm state that could not be read is not evidence of either, so the pending token
        //    is put back (inside its TTL, attempts unchanged) and the caller may retry.
        // An armed answer is kept in `arm1` for the second re-check.
        struct ArmSnapshot {
            std::string arm_id;
            std::chrono::steady_clock::time_point deadline;
            std::chrono::steady_clock::time_point read_at;
            std::chrono::system_clock::time_point wall_at; ///< wall time when that read STARTED
        };
        std::optional<ArmSnapshot> arm1;
        bool admitted_under_transient = false;
        const auto count_bg_refused = [this](const char* reason, const char* stage) {
            if (auto* m = auth_mgr_.metrics_registry())
                m->counter("yuzu_auth_break_glass_pending_refused_total",
                           {{"reason", reason}, {"stage", stage}})
                    .increment();
        };
        if (entry.break_glass) {
            const SsoOnlyGateResult gate1 = sso_only_local_password_gate(entry.username);
            // The request that performed the shared refresh can be given an "armed" answer whose read
            // started at or before a not-armed read this server holds (another login's own read
            // finished inside it). That answer is superseded: refuse it here, as a disarm, before
            // anything is verified or spent.
            const bool superseded1 = gate1.state == SsoOnlyLocalGate::kBreakGlassArmed &&
                                     gate1.last_not_armed_at && *gate1.last_not_armed_at >= gate1.read_at;
            if (gate1.state == SsoOnlyLocalGate::kBreakGlassArmed && !superseded1) {
                arm1 = ArmSnapshot{gate1.arm_id, gate1.deadline, gate1.read_at, gate1.read_wall_at};
            } else if (gate1.state == SsoOnlyLocalGate::kTransient) {
                const std::string uname = entry.username;
                const auto urole = entry.role;
                if (std::chrono::steady_clock::now() < entry.expires_at) {
                    std::lock_guard lock(mfa_pending_mu_);
                    mfa_pending_[pending] = std::move(entry);
                }
                res.status = 401;
                res.set_content(kFailureBody(res), "application/json");
                audit_log_for_principal(req, "mfa.login.failed", "error", uname,
                                        auth::role_to_string(urole), "User", uname,
                                        "break-glass arm state unreadable (nothing verified or "
                                        "spent)");
                count_bg_refused("transient", "pre_verify");
                return;
            } else {
                const bool window_ended = gate1.why == SsoOnlyRefusedWhy::kWindowEnded;
                res.status = 401;
                res.set_content(kFailureBody(res), "application/json");
                audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                        auth::role_to_string(entry.role), "User", entry.username,
                                        window_ended ? "break-glass no longer armed: window ended"
                                                     : "break-glass no longer armed: disarmed");
                count_bg_refused(window_ended ? "window_ended" : "disarmed", "pre_verify");
                return;
            }
        }

        // WP03 F15: RESERVE a durable per-account attempt BEFORE verifying (one DB statement:
        // lock check + increment). A locked account gets the SAME uniform 401 as a wrong code
        // (no lock oracle; the pending entry is already consumed); an attempt that cannot be
        // counted is never verified (503, fail closed).
        const auto reservation = mfa_budget_reserve(entry.username);
        if (reservation.budget == MfaBudget::kStoreUnavailable) {
            res.status = 503;
            res.set_header("Retry-After", "2");
            res.set_content(detail::a4_error(res, "authentication store is temporarily unavailable",
                                             {.retry_after_ms = 2000}),
                            "application/json");
            audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "mfa attempt could not be counted (fail-closed, nothing "
                                    "verified, no session minted)");
            return;
        }
        if (reservation.budget == MfaBudget::kLocked) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "mfa locked (failure budget exhausted)");
            return;
        }

        bool matched = false;
        bool used_recovery = false;
        bool store_unavailable = false;
        // #6079: what the verifier proved, carried unchanged to the mint below: the factor
        // generation read under the users row lock and the database instant its loading
        // statement captured before any cryptographic check (never the mint's own now()).
        LocalMfaProof proof{};
        // Strict shape gate (Gate 4 consistency N2 + unhappy UP-14/UP-20):
        //   - TOTP: exactly 6 ASCII digits
        //   - Recovery: any other shape goes through normalisation +
        //     base32 alphabet check at the store layer
        // Pre-PR1's heuristic admitted 7-digit numeric noise into the
        // recovery PBKDF2 scan (~10 ms CPU each) which compounded UP-11
        // into a sustained DoS vector.
        bool is_totp = code.size() == 6;
        if (is_totp) {
            for (char c : code) {
                if (c < '0' || c > '9') {
                    is_totp = false;
                    break;
                }
            }
        }
        if (is_totp) {
            auto r = db->mfa_verify_login_code(entry.username, code);
            if (r) {
                matched = r->ok;
                if (matched)
                    proof = {r->factor_gen, r->verified_ms};
            } else if (is_store_unavailable(r.error())) {
                // ★ SECURITY (architect BLOCK): a decrypt/store failure must
                // NEVER be treated as "wrong code" — that would silently
                // burn one of the user's limited attempts against a
                // transient outage, and (more importantly) is exactly the
                // class of error `AuthDBError::SecretUnavailable` exists to
                // distinguish from a genuine mismatch. `matched` stays
                // false either way (no session is minted), but this takes
                // a dedicated fail-closed 503 path below rather than the
                // uniform 401 "wrong code" body.
                store_unavailable = true;
            }
        } else {
            auto r = db->mfa_consume_recovery_code(entry.username, code);
            if (r && r->ok) {
                matched = true;
                used_recovery = true;
                proof = {r->factor_gen, r->verified_ms};
            } else if (!r && is_store_unavailable(r.error())) {
                store_unavailable = true; // outage → 503, never a burned attempt
            }
        }

        if (store_unavailable) {
            mfa_budget_refund(entry.username); // an outage proved nothing: not a spent guess
            res.status = 503;
            res.set_content(detail::a4_error(res, "authentication store is temporarily unavailable"),
                            "application/json");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_secret_unavailable_total", {{"route", "mfa_verify"}})
                    .increment();
            }
            audit_log_for_principal(req, "mfa.login.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "mfa_verify_login_code: secret/store unavailable "
                                    "(fail-closed, no session minted)");
            emit_event("mfa.login.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", entry.username},
                        {"reason", "store_unavailable"}},
                       {}, Severity::kCritical);
            return;
        }

        if (!matched)
            mfa_budget_note_failure(req, entry.username, auth::role_to_string(entry.role),
                                    reservation);
        else
            mfa_budget_refund(entry.username);

        if (!matched) {
            // Bump attempts counter and re-insert if still under the cap.
            // Once exhausted the entry stays erased and the operator must
            // start over from /login (rate-limit gap closure for H1+UP-11).
            // Capture identity BEFORE the move-back — reading entry.username
            // after `std::move(entry)` would emit a CC6.6 audit row with an
            // empty principal (governance safety-B1).
            const std::string uname = entry.username;
            const auto urole = entry.role;
            entry.attempts += 1;
            bool exhausted = entry.attempts >= kMfaMaxAttemptsPerPending;
            // Only re-insert if the entry is under the cap AND still within
            // its TTL — re-inserting an already-expired entry would
            // resurrect a token past its deadline for one more attempt
            // window until the next reap (governance UP-13).
            const bool reinsert =
                !exhausted && std::chrono::steady_clock::now() < entry.expires_at;
            std::size_t pending_size = 0;
            {
                std::lock_guard lock(mfa_pending_mu_);
                if (reinsert) {
                    mfa_pending_[pending] = std::move(entry);
                }
                pending_size = mfa_pending_.size();
            }
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.login.failed", "error", uname,
                                    auth::role_to_string(urole), "User", uname,
                                    exhausted ? "attempts exhausted"
                                              : (is_totp ? "totp code rejected"
                                                         : "recovery code rejected"));
            emit_event("mfa.login.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", uname},
                        {"method", is_totp ? "totp" : "recovery"},
                        {"attempts_exhausted", exhausted}},
                       {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_mfa_logins_total",
                           {{"method", is_totp ? "totp" : "recovery"},
                            {"result", exhausted ? "exhausted" : "failure"}})
                    .increment();
                m->gauge("yuzu_auth_mfa_pending_tokens")
                    .set(static_cast<double>(pending_size));
            }
            return;
        }

        // Terminal success — entry was already erased atomically at
        // lookup time. The TOTP/recovery code has already been verified
        // (and, for recovery, irreversibly consumed in AuthDB) above —
        // that DB-committed state change is real regardless of what the
        // session mint below does, so its audit row is emitted here,
        // unconditionally, rather than after the mint (#4107 Gate 8,
        // security-guardian: a denied mint used to silently drop this
        // TRUE row along with the false auth.login "ok" it was
        // previously bundled with).
        if (used_recovery) {
            audit_log_for_principal(req, "mfa.recovery_code.used", "ok", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "method=recovery");
        } else {
            audit_log_for_principal(req, "mfa.login.verified", "ok", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username);
        }
        emit_event(used_recovery ? "mfa.recovery_code.used" : "mfa.login.verified", req,
                   {{"source_ip", req.remote_addr},
                    {"username", entry.username},
                    {"auth_method", used_recovery ? "password+recovery" : "password+totp"}});
        // Mint the real session marked as MFA-verified.
        // #5342 Gate 7 (B4): the step-1 credential anchor — a password reset
        // or change committed since the pending /login denies this mint.
        if (mfa_verify_barrier_for_test_) // test seam, empty in production
            mfa_verify_barrier_for_test_("/login/mfa", proof);
        // Re-check the arm state once more at the mint (the code verification took time). A code
        // may already be spent here, so the three answers are kept apart:
        //  - armed: mint, unless the "not armed" time this server holds is at or after this
        //    read started (then it is a disarm, refused);
        //  - a definitive "not armed": refuse (the refusal is honest about a spent code);
        // This check reads the arm state ITSELF (no shared cache, no single flight), so a refresh
        // held by another request, or an old cache, cannot refuse a login whose code is spent.
        //  - unreadable: mint ONLY inside the bound the first re-check's read gives: before that
        //    window's own end, at most kArmSnapshotMaxAge after that read STARTED, the same arm
        //    window, and no "not armed" read on this server since. Otherwise refuse.
        // `now2` is sampled ONCE, AFTER the gate call returns (that call can itself take as long
        // as a bounded read), and both time checks use it. A login with no snapshot from the
        // first re-check never mints, whatever the gate says now.
        // The monotonic clock does not advance while the host is suspended, so those checks cannot
        // see a suspend after the first snapshot's read started. The wall clock is sampled with
        // `now2`, and was sampled when that read started, ONLY to refuse: if more than
        // kArmSnapshotMaxAge of wall time passed since then, an unreadable arm state is not admitted. A wall clock that moved backward
        // changes nothing; it is never evidence for admitting.
        if (entry.break_glass) {
            const SsoOnlyGateResult gate2 =
                sso_only_local_password_gate(entry.username, SsoOnlyArmRead::kOwnFreshRead);
            const auto now2 = arm_clock_now();
            const auto wall2 = arm_wall_clock_now();
            const bool transient_ok =
                arm1.has_value() && gate2.state == SsoOnlyLocalGate::kTransient &&
                now2 < arm1->deadline && arm_observation_fresh(arm1->read_at, now2) &&
                wall2 - arm1->wall_at <= kArmSnapshotMaxAge &&
                !arm1->arm_id.empty() && gate2.arm_id == arm1->arm_id &&
                !(gate2.last_not_armed_at && *gate2.last_not_armed_at >= arm1->read_at);
            // An armed own read is honoured only if the "not armed" time this server holds is
            // before it STARTED; a time at or after that is the newer fact (C-01, PR #8626
            // review). An own read records that time at its END, a shared refresh at its START,
            // so a shared "not armed" read that started before this read but finished during it
            // does not refuse it (a documented residual, auth-architecture.md arm-gate
            // invariant (2)).
            const bool armed_ok =
                gate2.state == SsoOnlyLocalGate::kBreakGlassArmed &&
                !(gate2.last_not_armed_at && *gate2.last_not_armed_at >= gate2.read_at);
            const bool admit = arm1.has_value() && (armed_ok || transient_ok);
            if (!admit) {
                const char* reason = "transient";
                const char* detail = "reason=break_glass_arm_state_unreadable_before_mint";
                const bool seen_removed =
                    arm1.has_value() && gate2.last_not_armed_at &&
                    *gate2.last_not_armed_at >= arm1->read_at;
                if ((arm1.has_value() && now2 >= arm1->deadline) ||
                    (gate2.state == SsoOnlyLocalGate::kRefused &&
                     gate2.why == SsoOnlyRefusedWhy::kWindowEnded)) {
                    reason = "window_ended";
                    detail = "reason=break_glass_window_ended_before_mint";
                } else if (gate2.state == SsoOnlyLocalGate::kRefused || seen_removed) {
                    reason = "disarmed";
                    detail = "reason=break_glass_disarmed_before_mint";
                }
                res.status = 401;
                res.set_content(kFailureBody(res), "application/json");
                audit_log_for_principal(req, "auth.login", "failure", entry.username,
                                        auth::role_to_string(entry.role), "User", entry.username,
                                        std::string(detail) +
                                            (used_recovery ? ";method=password+recovery"
                                                           : ";method=password+totp"));
                count_bg_refused(reason, "pre_mint");
                return;
            }
            admitted_under_transient = gate2.state == SsoOnlyLocalGate::kTransient;
        }
        auth::AuthManager::MintDenial denial = auth::AuthManager::MintDenial::kNone;
        auto token = auth_mgr_.create_local_session(entry.username, entry.role, entry.hash_hex,
                                                    proof, &denial);
        if (token.empty()) {
            // #4107 Gate 8 finding (security-guardian) - see the plain-
            // password-login call site's identical comment above (also
            // covers why the audit reason below doesn't assert
            // post_mint_recheck=true - cpp-expert Gate 8). #6079: the cause is the mint's own
            // (a factor, role or credential change, an unusable verification instant); the
            // client still sees the same uniform 401.
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(
                req, "auth.login", "failure", entry.username, auth::role_to_string(entry.role),
                "User", entry.username,
                std::string("reason=session_mint_failed;cause=") + mint_denial_cause(denial) +
                    ";method=" +
                    std::string(used_recovery ? "password+recovery" : "password+totp"));
            emit_event("auth.login", req,
                       {{"source_ip", req.remote_addr},
                        {"username", entry.username},
                        {"auth_method", used_recovery ? "password+recovery" : "password+totp"}},
                       {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_login_session_mint_denied_total").increment();
            }
            return;
        }
        mark_login_source_known(entry.username, entry.hash_hex, req);
        res.set_header("Set-Cookie", "yuzu_session=" + token + session_cookie_attrs());
        issue_device_cookie(res, entry.username, entry.hash_hex);
        res.set_content(R"({"status":"ok"})", "application/json");
        // Canonical auth.login row so SIEM queries that key on it for
        // session-creation parity across password, OIDC, and MFA paths
        // stay correct (Gate 4 architect S2 + happy-path S1 + S2).
        audit_log_for_principal(req, "auth.login", "ok", entry.username,
                                auth::role_to_string(entry.role), "User", entry.username,
                                std::string(used_recovery ? "method=password+recovery"
                                                          : "method=password+totp") +
                                    (admitted_under_transient ? ";arm_recheck=transient_admitted"
                                                              : ""));
        if (admitted_under_transient)
            spdlog::warn("break-glass login for '{}' completed while the arm state could not be "
                         "re-read (inside the bound from the read made before verification)",
                         ::yuzu::log_key_token(entry.username));
        if (auto* m = auth_mgr_.metrics_registry()) {
            if (admitted_under_transient)
                m->counter("yuzu_auth_break_glass_pending_transient_admitted_total").increment();
            m->counter("yuzu_auth_mfa_logins_total",
                       {{"method", used_recovery ? "recovery" : "totp"},
                        {"result", "success"}})
                .increment();
            std::lock_guard lock(mfa_pending_mu_);
            m->gauge("yuzu_auth_mfa_pending_tokens")
                .set(static_cast<double>(mfa_pending_.size()));
        }
    });

    // -- MFA enrollment bootstrap (PR3) ---------------------------------------
    //
    // POST /login/mfa/enroll — completes a login that /login blocked
    // because `mfa_enforcement` required MFA and the user had none. /login
    // issued a provisional TOTP secret + an enrollment-pending token; this
    // endpoint confirms the first code against that provisional secret,
    // promotes it to enrolled, mints the (MFA-verified) session, and
    // returns the one-time recovery codes for the browser to display.
    //
    // Only a 6-digit TOTP code is accepted — recovery codes don't exist
    // until enrollment completes, and the strict shape gate keeps the
    // PBKDF2 DoS surface closed (same posture as /login/mfa). Shares the
    // `is_login` rate-limit predicate so the provisional secret can't be
    // brute-forced. Uniform 401 body on every failure mode.
    sink.Post("/login/mfa/enroll", [this](const httplib::Request& req, httplib::Response& res) {
        auto kFailureBody = [](httplib::Response& r) {
            return detail::a4_error(r, "Invalid verification code");
        };

        auto pending = extract_form_value(req.body, "mfa_pending_token");
        auto code = extract_form_value(req.body, "code");

        // Atomically take ownership of the entry (see /login/mfa rationale —
        // without the move two concurrent confirms could both mint).
        MfaPending entry;
        bool found = false;
        {
            std::lock_guard lock(mfa_pending_mu_);
            reap_mfa_pending_locked();
            auto it = mfa_pending_.find(pending);
            if (it != mfa_pending_.end()) {
                entry = std::move(it->second);
                mfa_pending_.erase(it);
                found = true;
            }
        }
        if (!found) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log(req, "mfa.enroll.failed", "error", "User", "",
                      "pending token invalid or expired");
            return;
        }

        // Reject a login-challenge token replayed at the enrollment
        // endpoint — the inverse of the guard in /login/mfa.
        if (entry.kind != PendingKind::enrollment) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.enroll.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "login-challenge token used at enrollment endpoint");
            return;
        }

        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            // Uniform 401 (NOT 503) on db-null: matches the /login/mfa
            // sibling and avoids leaking "this pending token is valid" via
            // a distinct status during a store outage (Hermes L-1). The
            // real reason is in the audit detail only.
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.enroll.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "auth_db unavailable");
            return;
        }

        // Strict shape gate: exactly 6 ASCII digits.
        bool is_totp = code.size() == 6;
        if (is_totp) {
            for (char c : code) {
                if (c < '0' || c > '9') {
                    is_totp = false;
                    break;
                }
            }
        }

        std::vector<std::string> recovery_codes;
        LocalMfaProof proof{}; // #6079: the enrolment's generation and pre-crypto database instant
        bool verified = false;
        bool store_unavailable = false;
        bool entropy_unavailable = false; // #6995: store_unavailable, but a CSPRNG fault
        bool already_enrolled = false;
        bool credential_changed = false;
        bool enrollment_cancelled = false;
        if (is_totp) {
            // #5342 Gate 8 (F2): bind the enrolment to the credential this
            // pending login PROVED (the B4 hash carry) — a password change or
            // reset committed since makes the guarded UPDATE match nothing
            // (CredentialChanged), so an enrolment begun under a retired
            // password can never complete.
            auto r = db->mfa_verify_enrollment(entry.username, code, entry.hash_hex);
            if (r) {
                recovery_codes = std::move(r->recovery_codes);
                proof = {r->factor_gen, r->verified_ms};
                verified = true;
            } else if (r.error() == AuthDBError::CredentialChanged) {
                credential_changed = true;
            } else if (r.error() == AuthDBError::MfaAlreadyEnrolled) {
                // The account is already enrolled — a concurrent verify won the
                // race (or it was enrolled before this pending token committed).
                // NOT a wrong code and NOT an outage — handled distinctly below so
                // it neither burns a pending attempt nor emits a false
                // store-unavailable signal (#3777, CC7.2).
                already_enrolled = true;
            } else if (r.error() == AuthDBError::MfaEnrollmentCancelled) {
                // The provisional secret this code was verified against is no longer
                // the stored one (#3808): cleared or replaced by a disable, a
                // re-init, the stale-provisional sweep, `--mfa-reset` or a KEK
                // rewrap. The database cannot tell those apart, so nothing below
                // may name a cause. Benign: nothing was enrolled. NOT a store
                // outage — MfaEnrollmentCancelled is outside is_store_unavailable(),
                // so no 503 / degrade counter — and NOT a wrong code. Handled
                // distinctly below.
                enrollment_cancelled = true;
            } else if (is_store_unavailable(r.error())) {
                // ★ SECURITY (architect BLOCK): a decrypt/store failure must
                // NEVER be treated as "wrong code" here either — same
                // reasoning as /login/mfa. No session is minted regardless;
                // this only routes to a distinct fail-closed 503 below
                // instead of burning an attempt on a transient outage.
                store_unavailable = true;
                entropy_unavailable = is_entropy_failure(r.error());
            }
        }

        if (credential_changed) {
            // #5342 Gate 8 (F2): the account's password changed after the login
            // that issued this token. Uniform 401 (no oracle for the attacker
            // who may hold an old-password token); the truth is in the audit
            // detail. The token was move-erased on take-ownership above and is
            // deliberately NOT re-inserted — it is spent. Nothing was enrolled
            // and no session is minted.
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            record_enroll_credential_changed(req, entry.username, entry.role);
            return;
        }

        if (already_enrolled) {
            // Distinct benign outcome: audit as a race (not a rejected code) and
            // tell the caller the true state. No session is minted (as on every
            // non-success path here); the operator simply completes login
            // normally, now enrolled. The pending entry was already move-erased on
            // take-ownership above (a verify consumes its token), so there is
            // nothing further to drop — unlike the wrong-code path, this branch
            // never re-inserts it, so the one-shot token is spent.
            audit_log_for_principal(req, "mfa.enroll.race", "ok", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "already enrolled by a concurrent verify; no duplicate "
                                    "enrollment");
            res.status = 409;
            res.set_content(detail::a4_error(res, "MFA is already enrolled on this account"),
                            "application/json");
            return;
        }

        if (enrollment_cancelled) {
            // The provisional enrollment changed under this verify. The pending
            // token was move-erased on take-ownership above and is NOT
            // re-inserted: its provisional secret is gone or replaced, so it is
            // spent and the operator must sign in again to start over. No session
            // is minted. Audited as its own benign outcome — never mfa.enroll.failed
            // (a bad code) nor the kCritical store-unavailable event. The detail
            // states only the observed fact, in the key=value style of
            // `step_up_proof=...`: a SIEM or auditor reading a named cause would
            // look for a matching mfa.disabled row that may never have existed.
            audit_log_for_principal(req, "mfa.enroll.cancelled", "ok", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    "reason=provisional_secret_changed; nothing enrolled");
            res.status = 409;
            res.set_content(detail::a4_error(res, "MFA enrollment was cancelled or replaced; "
                                                  "sign in again to start over"),
                            "application/json");
            return;
        }

        if (store_unavailable) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "authentication store is temporarily unavailable"),
                            "application/json");
            if (entropy_unavailable) {
                // #6995: the recovery-code draw faulted and the enrolment rolled back.
                mfa_entropy::count(auth_mgr_.metrics_registry(), mfa_entropy::kSiteRecovery);
            } else if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_secret_unavailable_total", {{"route", "mfa_enroll"}})
                    .increment();
            }
            audit_log_for_principal(req, "mfa.enroll.failed", "error", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    entropy_unavailable
                                        ? "csprng_unavailable: mfa_recovery (mfa_verify_enrollment, "
                                          "fail-closed, enrollment rolled back, no session minted)"
                                        : "mfa_verify_enrollment: secret/store unavailable "
                                          "(fail-closed, no session minted)");
            emit_event("mfa.enroll.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", entry.username},
                        {"reason", entropy_unavailable ? "csprng_unavailable"
                                                       : "store_unavailable"}},
                       {}, Severity::kCritical);
            return;
        }

        if (!verified) {
            // Bump attempts; re-insert if still under the cap. The
            // provisional secret persists in the DB across retries (it is
            // NOT re-revealed) so the operator keeps the QR they already
            // scanned; only the next 30s code is needed.
            //
            // Capture identity BEFORE the move-back — reading entry.username
            // after `std::move(entry)` would emit a CC6.6 audit row with an
            // empty principal (governance safety-B1). Snapshot the pending
            // count under the same lock and publish metrics OUTSIDE it, so
            // mfa_pending_mu_ is never held across the metrics-registry lock
            // (lock-discipline parity with /login/mfa; cpp-safety SHOULD).
            const std::string uname = entry.username;
            const auto urole = entry.role;
            entry.attempts += 1;
            bool exhausted = entry.attempts >= kMfaMaxAttemptsPerPending;
            // Re-insert only if under the cap AND still within TTL (UP-13).
            const bool reinsert =
                !exhausted && std::chrono::steady_clock::now() < entry.expires_at;
            std::size_t pending_size = 0;
            {
                std::lock_guard lock(mfa_pending_mu_);
                if (reinsert) {
                    mfa_pending_[pending] = std::move(entry);
                }
                pending_size = mfa_pending_.size();
            }
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(
                req, "mfa.enroll.failed", "error", uname, auth::role_to_string(urole), "User",
                uname,
                exhausted ? "attempts exhausted"
                          : (is_totp ? "totp code rejected" : "malformed code"));
            emit_event("mfa.enroll.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", uname},
                        {"method", "enroll"},
                        {"attempts_exhausted", exhausted}},
                       {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                // Failure-counter parity with /login/mfa so enrollment
                // brute-force / storm is alertable (cons-S2 / sre).
                m->counter("yuzu_auth_mfa_logins_total",
                           {{"method", "enroll"},
                            {"result", exhausted ? "exhausted" : "failure"}})
                    .increment();
                m->gauge("yuzu_auth_mfa_pending_tokens")
                    .set(static_cast<double>(pending_size));
            }
            return;
        }

        // Enrollment confirmed - TOTP secret is already durably promoted
        // to enrolled and the recovery codes already generated server-
        // side, regardless of what the session mint below does, so their
        // audit rows fire here, unconditionally (#4107 Gate 8, security-
        // guardian: a denied mint used to silently drop these TRUE rows
        // along with the false auth.login "ok" they were previously
        // bundled with). The recovery codes' one-time VALUE reveal to the
        // client stays gated on a successful mint below - only the fact
        // that they were generated is unconditional.
        audit_log_for_principal(req, "mfa.enroll.verified", "ok", entry.username,
                                auth::role_to_string(entry.role), "User", entry.username,
                                "enforcement bootstrap");
        audit_log_for_principal(req, "mfa.recovery_codes.generated", "ok", entry.username,
                                auth::role_to_string(entry.role), "User", entry.username);
        emit_event("mfa.enroll.verified", req,
                   {{"source_ip", req.remote_addr}, {"username", entry.username}});
        // Mint the MFA-verified session and return the recovery codes for
        // the one-time reveal.
        // #5342 Gate 7 (B4): the step-1 credential anchor — a password reset
        // or change committed since the pending /login denies this mint.
        if (mfa_verify_barrier_for_test_) // test seam, empty in production
            mfa_verify_barrier_for_test_("/login/mfa/enroll", proof);
        auth::AuthManager::MintDenial denial = auth::AuthManager::MintDenial::kNone;
        auto token = auth_mgr_.create_local_session(entry.username, entry.role, entry.hash_hex,
                                                    proof, &denial);
        if (token.empty()) {
            // #4107 Gate 8 finding (security-guardian) - see the plain-
            // password-login call site's identical comment. Enrollment
            // itself already committed (TOTP confirmed, recovery codes
            // generated) - only the SESSION mint is denied here, which is
            // correct and safe: the account's role changed (or the store
            // degraded) during this flow, so no session should be handed
            // out regardless of enrollment status. The recovery-codes
            // one-time reveal is correctly withheld on this path too.
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "auth.login", "failure", entry.username,
                                    auth::role_to_string(entry.role), "User", entry.username,
                                    std::string("reason=session_mint_failed;cause=") +
                                        mint_denial_cause(denial) + ";method=password+totp-enroll");
            emit_event("auth.login", req,
                       {{"source_ip", req.remote_addr}, {"username", entry.username}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_login_session_mint_denied_total").increment();
            }
            return;
        }
        mark_login_source_known(entry.username, entry.hash_hex, req);
        res.set_header("Set-Cookie", "yuzu_session=" + token + session_cookie_attrs());
        issue_device_cookie(res, entry.username, entry.hash_hex);
        nlohmann::json body = {{"status", "ok"}, {"recovery_codes", recovery_codes}};
        res.set_content(body.dump(), "application/json");
        // Canonical auth.login row (session-creation parity with the
        // password / OIDC / login-challenge paths).
        audit_log_for_principal(req, "auth.login", "ok", entry.username,
                                auth::role_to_string(entry.role), "User", entry.username,
                                "method=password+totp-enroll");
        if (auto* m = auth_mgr_.metrics_registry()) {
            m->counter("yuzu_auth_mfa_logins_total", {{"method", "enroll"}, {"result", "success"}})
                .increment();
            std::lock_guard lock(mfa_pending_mu_);
            m->gauge("yuzu_auth_mfa_pending_tokens")
                .set(static_cast<double>(mfa_pending_.size()));
        }
    });

    // -- MFA step-up (PR2) ----------------------------------------------------
    //
    // POST /login/mfa/stepup — re-prove MFA for an existing session so the
    // session's mfa_verified_at refreshes and the high-risk REST/Settings
    // gate at `mfa_step_up.hpp` lets the next mutation through. The endpoint
    // is rate-limited at the server pre-routing layer (`is_login`
    // predicate widened to include this path) so a malicious operator with
    // a valid session cannot pound the TOTP space to brute-force the secret.
    //
    // Failure-mode taxonomy mirrors POST /login/mfa: uniform 401 body
    // regardless of whether the session was missing/stale, the code shape
    // was wrong, or the code mismatched. Discriminator lives in the audit
    // detail only (token-validity oracle defence). API-token principals
    // hit this endpoint with auth_source != "local"/"oidc" — they get a
    // 400 (session step-up is the wrong tool for token rotation).
    sink.Post("/login/mfa/stepup", [this](const httplib::Request& req, httplib::Response& res) {
        auto kFailureBody = [](httplib::Response& r) {
            return detail::a4_error(r, "MFA step-up failed");
        };

        auto session = require_auth(req, res);
        if (!session)
            return;

        // Only LOCAL sessions can step up here: this endpoint verifies a
        // TOTP / recovery code against a local `users` row. Three other
        // principal kinds reach this code and must be rejected with a
        // precise remediation rather than a misleading 401:
        //   - bearer (api_token/mcp_token): no session to step up; re-issue
        //     the token.
        //   - OIDC: no local secret exists (create_oidc_session never
        //     writes a users row), so mfa_verify_login_code would always
        //     fail. The step-up gate already routes OIDC callers to
        //     /auth/oidc/start; this 400 keeps the endpoint contract honest
        //     instead of silently dead-ending them on a 401 (governance
        //     cons-B1). Audit + correlation_id keep both branches traceable.
        //   - SAML: no local secret exists (the row a SAML sign-in writes
        //     carries no credential); MFA attestation for SAML is deferred to
        //     a future release. Return a clear denial rather than the
        //     misleading API-token message (governance R12).
        //
        // A fourth kind, `engine_token` (design doc §6), also reaches this
        // code: `is_oidc`/`is_saml` are both false for it, so it falls into
        // the same "bearer credential cannot step up" branch as api_token/
        // mcp_token below — a 400, never a session mutation. Correct posture:
        // an engine session has no local secret and no MFA-enrolled user to
        // step up (§9), so denial here is intended, not an accidental
        // fallthrough.
        if (session->auth_source != "local") {
            const bool is_oidc = session->auth_source == "oidc";
            const bool is_saml = session->auth_source == "saml";
            const auto cid = detail::make_correlation_id();
            res.status = 400;
            const char* msg =
                is_oidc ? "OIDC sessions re-prove MFA by re-authenticating with the "
                          "identity provider — start a new SSO sign-in at /auth/oidc/start, "
                          "not local step-up"
                : is_saml ? "SAML sessions cannot satisfy step-up in this release; "
                            "re-authenticating does not help"
                : "step-up is for session-cookie callers only — re-issue the API "
                  "token to refresh MFA proof";
            nlohmann::json envelope = {
                {"error",
                 {{"code", 400},
                  {"message", msg},
                  {"correlation_id", cid}}},
                {"meta", {{"api_version", "v1"}}}};
            res.set_content(envelope.dump(), "application/json");
            const char* audit_detail =
                is_oidc ? "oidc session cannot local step up (re-SSO)"
                : is_saml ? "saml session cannot local step up (no mfa this release)"
                : "bearer credential cannot step up";
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User",
                                    session->username,
                                    std::string(audit_detail) +
                                        " (auth_source=" + session->auth_source + ")");
            return;
        }

        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            res.status = 503;
            res.set_content(detail::a4_error(res, "auth_db unavailable"), "application/json");
            return;
        }

        auto code = extract_form_value(req.body, "code");
        if (code.empty()) {
            res.status = 400;
            res.set_content(detail::a4_error(res, "missing code"), "application/json");
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User",
                                    session->username, "missing code");
            return;
        }

        // Strict shape gate (same as /login/mfa): 6 ASCII digits → TOTP,
        // anything else → recovery code path. Defeats the CPU-DoS shape
        // oracle that a 7-digit numeric noise would otherwise trip.
        bool is_totp = code.size() == 6;
        if (is_totp) {
            for (char c : code) {
                if (c < '0' || c > '9') {
                    is_totp = false;
                    break;
                }
            }
        }
        // Recovery-code verification scans PBKDF2 hashes: take the process-wide slot BEFORE the
        // lock check and the reservation, so a full budget is a 429 for locked and unlocked
        // accounts alike (no lock-state oracle), and nothing needs refunding.
        std::optional<Pbkdf2Budget::Slot> recovery_slot;
        if (!mfa_code_is_totp_shape(code)) {
            recovery_slot.emplace(acquire_pbkdf2(Pbkdf2Class::kAuthenticated, req, "mfa_recovery",
                                                   "u:" + session->username));
            if (!recovery_slot->ok()) {
                refuse_pbkdf2_busy(res);
                return;
            }
        }
        // WP03 F8: the same reserve-before-verify per-account budget as /login/mfa, so a
        // hijacked cookie session cannot guess step-up codes online. Uniform 401 when locked;
        // 503 (fail closed, nothing verified) when the attempt cannot be counted.
        const auto reservation = mfa_budget_reserve(session->username);
        if (reservation.budget != MfaBudget::kOpen) {
            const bool locked = reservation.budget == MfaBudget::kLocked;
            res.status = locked ? 401 : 503;
            if (!locked)
                res.set_header("Retry-After", "2");
            res.set_content(locked ? kFailureBody(res)
                                   : detail::a4_error(
                                         res, "authentication store is temporarily unavailable",
                                         {.retry_after_ms = 2000}),
                            "application/json");
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User",
                                    session->username,
                                    locked ? "mfa locked (failure budget exhausted)"
                                           : "mfa attempt could not be counted (fail-closed, "
                                             "nothing verified)");
            return;
        }
        bool matched = false;
        bool used_recovery = false;
        bool store_unavailable = false;
        LocalMfaProof proof{}; // #6079: the verifier's generation and pre-crypto database instant
        if (is_totp) {
            auto r = db->mfa_verify_login_code(session->username, code);
            if (r) {
                matched = r->ok;
                if (matched)
                    proof = {r->factor_gen, r->verified_ms};
            } else if (is_store_unavailable(r.error())) {
                // ★ SECURITY (architect BLOCK): never collapse a decrypt/
                // store failure into "wrong code" — no session mutation
                // happens either way, but the caller (and audit trail)
                // deserves a distinct fail-closed signal.
                store_unavailable = true;
            }
        } else {
            auto r = db->mfa_consume_recovery_code(session->username, code);
            if (r && r->ok) {
                matched = true;
                used_recovery = true;
                proof = {r->factor_gen, r->verified_ms};
            } else if (!r && is_store_unavailable(r.error())) {
                store_unavailable = true; // outage → 503, never a burned attempt
            }
        }

        if (store_unavailable) {
            mfa_budget_refund(session->username); // an outage proved nothing
            res.status = 503;
            res.set_content(detail::a4_error(res, "authentication store is temporarily unavailable"),
                            "application/json");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_secret_unavailable_total", {{"route", "mfa_stepup"}})
                    .increment();
            }
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User",
                                    session->username,
                                    "mfa_verify_login_code: secret/store unavailable "
                                    "(fail-closed)");
            emit_event("mfa.step_up.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", session->username},
                        {"reason", "store_unavailable"}},
                       {}, Severity::kCritical);
            return;
        }

        if (!matched)
            mfa_budget_note_failure(req, session->username, auth::role_to_string(session->role),
                                    reservation);
        else
            mfa_budget_refund(session->username);

        if (!matched) {
            res.status = 401;
            res.set_content(kFailureBody(res), "application/json");
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User",
                                    session->username,
                                    is_totp ? "totp code rejected" : "recovery code rejected");
            emit_event("mfa.step_up.failed", req,
                       {{"source_ip", req.remote_addr},
                        {"username", session->username},
                        {"method", is_totp ? "totp" : "recovery"}},
                       {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_mfa_step_up_total",
                           {{"method", is_totp ? "totp" : "recovery"}, {"result", "failure"}})
                    .increment();
            }
            return;
        }

        // Success: stamp the proof on the existing session row. The stamp stores the verifier's
        // own carried database instant and factor generation, not `system_clock::now()`
        // (HA WS-1/1a, #6079). The cookie itself does NOT rotate: the
        // step-up refreshes a session attribute, it does not mint a new
        // session (which would break in-flight HTMX requests from the
        // same browser tab).
        auto token = extract_session_cookie(req);
        if (mfa_verify_barrier_for_test_) // test seam, empty in production
            mfa_verify_barrier_for_test_("/login/mfa/stepup", proof);
        // #6079: the stamp stores the verifier's own generation and instant. Anything but
        // kStamped admits nothing new (the clear, where one was needed, is the primitive's): a
        // kFutureDated stamp left no proof (mark_mfa wrote 0); after kFactorChanged the
        // recheck clears the proof, and if that clear fails the row keeps a proof bound to the
        // OLD generation, which equality refuses. The answer is the uniform 401 (503 for a
        // store error), and the audit detail says why. kNoSession keeps the pre-binding wording.
        const auto stamp = auth_mgr_.stamp_session_mfa_proof(token, proof);
        if (stamp != auth::AuthManager::MfaStampOutcome::kStamped) {
            using O = auth::AuthManager::MfaStampOutcome;
            const char* why = "session vanished during step-up";
            switch (stamp) {
            case O::kFutureDated:
                why = "verification_future_dated";
                break;
            case O::kFactorChanged:
                why = "factor_changed_during_step_up";
                break;
            case O::kStoreError:
                why = "step_up_proof_store_error";
                break;
            case O::kInvalidProof:
                why = "step_up_proof_invalid";
                break;
            case O::kNoSession:
            case O::kStamped:
                break;
            }
            if (stamp == O::kStoreError) {
                // The code was valid and is ALREADY consumed (the TOTP counter or recovery code
                // is spent), but the stamp could not be confirmed: the store write failed, or the
                // factor recheck could not read the generation and the proof was cleared (a
                // failed clear in that double fault leaves a genuine proof for the current
                // generation). An outage, not a bad credential, yet a retry with the SAME code is a
                // 401 replay: so no retry_after_ms (an immediate retry cannot succeed) and a
                // message that tells the operator to wait for the next code.
                res.status = 503;
                res.set_content(
                    detail::a4_denial(res, 503,
                                      "Your code was accepted but could not be recorded. Wait for "
                                      "the next code and try again.",
                                      detail::A4ErrorOpts{}),
                    "application/json");
            } else {
                res.status = 401;
                res.set_content(kFailureBody(res), "application/json");
            }
            audit_log_for_principal(req, "mfa.step_up.failed", "error", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    why);
            return;
        }
        res.set_content(R"({"status":"ok"})", "application/json");
        audit_log_for_principal(req, "mfa.step_up.passed", "ok", session->username,
                                auth::role_to_string(session->role), "User", session->username,
                                used_recovery ? "method=recovery" : "method=totp");
        emit_event("mfa.step_up.passed", req,
                   {{"source_ip", req.remote_addr},
                    {"username", session->username},
                    {"method", used_recovery ? "recovery" : "totp"}});
        if (auto* m = auth_mgr_.metrics_registry()) {
            m->counter("yuzu_auth_mfa_step_up_total",
                       {{"method", used_recovery ? "recovery" : "totp"}, {"result", "success"}})
                .increment();
        }
    });

    // -- Logout ---------------------------------------------------------------
    sink.Post("/logout", [this](const httplib::Request& req, httplib::Response& res) {
        auto token = extract_session_cookie(req);
        // db_persisted=false ⇒ the durable session row was NOT deleted (store
        // error); the cookie could still rehydrate a valid session on another
        // replica, so logout is only PARTIAL: do not audit/report a clean
        // success (adversarial-round blocker #3). The degrade metric was already
        // incremented in invalidate_session.
        //
        // Read before the sign-out: afterwards the session is gone or refused, so neither the
        // audit row nor the event could name it.
        const auto who = resolve_session(req);
        // This route ends the COOKIE's session. A request that also carries a token header can
        // be pinned to, or fall back to, that token's account, so its row and event take the
        // name from the cookie alone, and no name when the cookie cannot be read.
        const bool two_credentials = !token.empty() &&
                                     (!req.get_header_value("Authorization").empty() ||
                                      !req.get_header_value("X-Yuzu-Token").empty());
        std::optional<auth::Session> signed_out = who;
        if (two_credentials) {
            signed_out.reset();
            if (token.size() <= auth::kMaxSessionTokenLength && !session_unreadable(req))
                signed_out = auth_mgr_.validate_session(token, auth::SessionTouch::kNone,
                                                        /*unreadable=*/nullptr,
                                                        /*confirmation_age=*/nullptr,
                                                        /*unnarrowed=*/true);
        }
        // When that read could not reach the session or its account (`session_unreadable`), the
        // sign-out's existence read is skipped, so that a failing store does not hold the worker
        // for a further store timeout. The delete is still attempted. This handler's own read
        // decides, not the pre-routing one, so a store that has answered again is asked as usual
        // and the signed-out account is named before its row is deleted.
        const auto outcome = token.empty()
                                 ? auth::AuthManager::SignOut::kDone
                                 : auth_mgr_.sign_out_session(token, session_unreadable(req));
        const bool db_persisted = outcome == auth::AuthManager::SignOut::kDone ||
                                  outcome == auth::AuthManager::SignOut::kNoSession;
        // No row only when the store answered that there is no such session and no credential
        // named a principal.
        if (outcome != auth::AuthManager::SignOut::kNoSession || who) {
            const std::string result = db_persisted ? "success" : "partial";
            const std::string detail = db_persisted ? "" : "db_error=true";
            // A default-constructed session names nobody and stops the helpers resolving the
            // request again.
            if (two_credentials && !signed_out) {
                audit_log_for_principal(req, "auth.logout", result, /*principal=*/{},
                                        /*principal_role=*/{}, /*target_type=*/{},
                                        /*target_id=*/{}, detail);
                const auth::Session nobody{};
                emit_event("auth.logout", req, {}, {}, Severity::kInfo, &nobody);
            } else {
                if (signed_out)
                    audit_log_for_session(
                        req, *signed_out,
                        auth::role_to_string(auth::effective_role(*signed_out)), "auth.logout",
                        result, /*target_type=*/{}, /*target_id=*/{}, detail);
                else if (const auto admitted_as =
                             token.empty() ? std::string{} : auth_mgr_.session_admitted_username(token);
                         !admitted_as.empty())
                    // A retry finds the session already refused here, so nothing resolves; the
                    // record of the admission still names the account.
                    audit_log_for_principal(req, "auth.logout", result, admitted_as,
                                            /*principal_role=*/{}, /*target_type=*/{},
                                            /*target_id=*/{}, detail);
                else
                    audit_log(req, "auth.logout", result, /*target_type=*/{}, /*target_id=*/{},
                              detail);
                emit_event("auth.logout", req, {}, {}, Severity::kInfo,
                           signed_out ? &*signed_out : nullptr);
            }
        }
        const bool is_htmx = !req.get_header_value("HX-Request").empty();
        if (!db_persisted) {
            // FAIL CLOSED (adversarial-round #2, C2): the durable row was NOT
            // deleted. This server refuses the session (kRefusedHere), but another
            // server, or this one after a restart, would accept it. Do NOT clear the
            // cookie — that would look like a clean logout AND destroy the only
            // credential a retry needs — and do NOT redirect an HTMX client to
            // /login. Return a visible error on BOTH surfaces so the human/API
            // caller knows logout is incomplete and retries (the durable delete
            // is idempotent). The degrade metric already fired in
            // invalidate_session; ops sees the `partial` audit row.
            res.status = 503;
            if (outcome == auth::AuthManager::SignOut::kRefusedHere) {
                if (is_htmx)
                    res.set_content(
                        "<div class=\"error\">Sign-out is not complete. This server has signed "
                        "this session out, but the stored session could not be deleted, so "
                        "another server, or this one after a restart, may still accept it. "
                        "Please retry.</div>",
                        "text/html");
                else
                    res.set_content(
                        R"({"status":"partial","detail":"this server has signed the session out, but the stored session could not be deleted; another server, or this one after a restart, may still accept it; retry to complete sign-out"})",
                        "application/json");
                return;
            }
            if (is_htmx)
                res.set_content("<div class=\"error\">Logout could not be completed (the session "
                                "store is unavailable). You are still signed in — please retry.</div>",
                                "text/html");
            else
                res.set_content(
                    R"({"status":"partial","detail":"the durable session could not be deleted; you are still signed in, retry to complete logout"})",
                    "application/json");
            return;
        }
        // Success — the durable row is gone; clear the cookie and finish.
        res.set_header("Set-Cookie", "yuzu_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
        if (is_htmx) {
            // Back to the sign-in panel on the landing page.
            res.set_header("HX-Redirect", "/home");
            res.set_content("", "text/plain");
        } else {
            res.set_content(R"({"status":"ok"})", "application/json");
        }
    });

    // -- OIDC SSO endpoints ---------------------------------------------------
    sink.Get("/auth/oidc/start", [this](const httplib::Request& req, httplib::Response& res) {
        // Take a lease on the published provider and copy the settings this request reads,
        // under the shared lock, then DROP the lock: `start_auth_flow` can run lazy discovery
        // (network I/O), and a lock held across it makes a Settings save wait for the slowest
        // in-flight request (#5692). The lease keeps the provider alive after a swap.
        oidc::OidcProvider::Lease provider;
        std::string redirect_uri;
        {
            yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
            std::shared_lock oidc_lock(oidc_mu_);
            if (!oidc_provider_ || !oidc_provider_->is_enabled()) {
                res.status = 404;
                res.set_content(detail::a4_error(res, "OIDC not configured"), "application/json");
                return;
            }
            redirect_uri = cfg_.oidc_redirect_uri;
            provider = oidc_provider_->acquire_lease();
        }
        // Use the configured redirect URI only — never derive from the
        // Host header, which can be manipulated for phishing attacks (M3).
        if (redirect_uri.empty()) {
            res.status = 500;
            res.set_content(
                detail::a4_error(res, "OIDC redirect_uri not configured — set "
                                       "--oidc-redirect-uri or YUZU_OIDC_REDIRECT_URI"),
                "application/json");
            spdlog::error("OIDC auth flow blocked: redirect_uri not configured");
            return;
        }
        // Bind this flow to THIS browser: the secret goes out only as a cookie on this very
        // response (never in the redirect URL); the provider keeps its hash, and the callback
        // must present the secret back. `start_auth_flow` throws if the platform crypto fails:
        // answer a plain 500 and set nothing, never a redirect without a binding cookie.
        oidc::OidcProvider::AuthFlowStart flow;
        try {
            flow = provider->start_auth_flow(redirect_uri);
        } catch (const std::exception& e) {
            spdlog::error("OIDC auth flow could not start: {}", e.what());
            res.status = 500;
            res.set_content(detail::a4_error(res, "could not start the SSO sign-in flow"),
                            "application/json");
            return;
        }
        res.set_header("Set-Cookie", oidc_bind_cookie_set(cfg_.https_enabled, flow.binding_secret));
        res.set_redirect(flow.url);
    });

    sink.Get("/auth/callback", [this](const httplib::Request& req, httplib::Response& res) {
        // Lease + settings snapshot under the shared lock, then drop it (see /auth/oidc/start):
        // `handle_callback` does the token POST and the JWKS fetch, so holding the lock across
        // it made a Settings save wait behind a sign-in, and every new sign-in behind that save.
        oidc::OidcProvider::Lease provider;
        std::string admin_group_setting;
        std::string scim_link_claim_setting;
        {
            yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
            std::shared_lock oidc_lock(oidc_mu_);
            if (!oidc_provider_) {
                res.status = 404;
                res.set_content("OIDC not configured", "text/plain");
                return;
            }
            admin_group_setting = cfg_.oidc_admin_group;
            scim_link_claim_setting = cfg_.oidc_scim_link_claim;
            provider = oidc_provider_->acquire_lease();
        }

        // Check for error response from IdP
        auto error = req.get_param_value("error");
        if (!error.empty()) {
            auto desc = req.get_param_value("error_description");
            spdlog::warn("OIDC error from IdP: {} - {}", ::yuzu::log_key_token(error),
                         ::yuzu::log_key_token(desc));
            // cons-S1: mirror the SAML ACS early-error branches — emit an
            // audit row, not just a metric bump, so an IdP-side denial shows
            // up in Yuzu's own audit trail.
            audit_log(req, "auth.oidc_login_failed", "error", {}, {},
                      "idp error: " + detail::sanitize_detail_value(error));
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_denied");
            return;
        }

        auto code = req.get_param_value("code");
        auto state = req.get_param_value("state");

        if (code.empty() || state.empty()) {
            // cons-S1: mirror the SAML ACS early-error branches — emit an
            // audit row, not just a metric bump.
            audit_log(req, "auth.oidc_login_failed", "error", {}, {}, "missing code or state");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_invalid");
            return;
        }

        // Browser binding. Exact-name cookie match (a `foo__Host-yuzu_oidc_bind` cookie cannot
        // shadow it). A MISSING cookie is refused here without consulting the provider, so the
        // pending flow is left for the initiating browser (for example a link opened in a
        // different browser, or an expired cookie). A WRONG cookie is refused by the
        // provider, which also leaves the flow in place. Both answer with the same generic
        // `sso_failed` redirect as every other callback failure and differ only in the audited
        // reason token.
        const std::string binding_secret = find_cookie_value(
            req.get_header_value("Cookie"), oidc_bind_cookie_name(cfg_.https_enabled));
        if (binding_secret.empty()) {
            spdlog::warn("OIDC callback: missing browser-binding cookie, login refused");
            audit_log(req, "auth.oidc_login_failed", "failure", {}, {},
                      "reason=browser_binding_missing");
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "browser_binding_missing"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        bool binding_verified = false;
        auto result =
            provider->handle_callback(code, state, binding_secret, &binding_verified);
        // Was the provider replaced by a Settings save while the exchange ran? The settings this
        // handler copied (admin group, issuer through the provider) belong to the provider it
        // leased; if a save has since replaced it, minting a session now would map a role under
        // configuration the operator has already changed. Compare under the shared lock and
        // WHILE THE LEASE IS STILL HELD: the leased provider then cannot be destroyed, so a
        // newer provider cannot reuse its address and make the pointers compare equal. This
        // first check is made before any group, role or session work, so a refusal has no side
        // effects. The lease is KEPT until the second check, made right after the session is
        // minted (below): the group sync, the SCIM read and the durable session write between the
        // two take as long as the database takes (milliseconds when healthy, bounded by the
        // statement and pool timeouts when it is not), and a save landing in that span would
        // otherwise leave a session minted under the replaced configuration. A save that lands
        // after the second check is ordered after this sign-in.
        bool superseded = false;
        if (result) {
            yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
            std::shared_lock oidc_lock(oidc_mu_);
            superseded = oidc_provider_.get() != provider.get();
        }
        // One durable row per change of the recorded administrator group.
        const auto audit_fact_change = [this, &req](const std::string& principal,
                                                    const std::string& role,
                                                    const auth::SsoAdminFactChange& change) {
            const auto& before = change.previous_group;
            const auto& after = change.stored_group;
            if (before == after)
                return;
            std::string fact_detail = std::string("transition=") + (before.empty()  ? "asserted"
                                                                    : after.empty() ? "cleared"
                                                                                    : "changed");
            if (!before.empty())
                fact_detail += ";previous_group=" + detail::sanitize_detail_value(before);
            if (!after.empty())
                fact_detail += ";admin_group=" + detail::sanitize_detail_value(after);
            audit_log_for_principal(req, "auth.oidc_admin_fact", "ok", principal, role, "User",
                                    principal, fact_detail);
        };
        if (!result || superseded)
            provider = oidc::OidcProvider::Lease{};
        else if (after_first_provider_check_for_test_)
            after_first_provider_check_for_test_();
        // The binding cookie is single-use and is cleared only when THIS visitor's cookie proved
        // a pending flow (a success, or a failure after the match); a success then appends the
        // session cookie after it. A callback that matches no pending flow leaves the cookie in place,
        // so a sign-in the visitor has in progress is not disturbed. `binding_verified` is the
        // provider's own answer, so a failure reason added to `handle_callback` later defaults
        // to NOT clearing.
        if (binding_verified)
            res.set_header("Set-Cookie", oidc_bind_cookie_clear(cfg_.https_enabled));

        // #5182: a sign-in that resolves `user` removes an earlier administrator record now,
        // before any check below can refuse it. A failure does not refuse here (that would not
        // remove the record): it is counted and audited, and the identity write below tries
        // again and refuses the sign-in if it cannot.
        if (result && auth::resolve_role_from_groups(result.value().groups,
                                                     admin_group_setting) != auth::Role::admin) {
            const std::string principal =
                oidc::oidc_principal_id(result.value().iss, result.value().sub);
            auth::SsoAdminFactChange cleared;
            if (auth_mgr_.clear_sso_admin_fact(principal, &cleared))
                audit_fact_change(principal, "user", cleared);
            else
                audit_log_for_principal(req, "auth.oidc_admin_fact", "failure", principal, "user",
                                        "User", principal, "transition=clear_failed");
        }
        if (!result) {
            // A binding refusal keeps the generic user-facing shape; only the audit detail and
            // the analytics event name it, by a fixed token (never the provider's free text).
            // Empty for every other failure.
            std::string binding_reason;
            if (result.error() == oidc::OidcProvider::kBrowserBindingMismatch)
                binding_reason = "browser_binding_mismatch";
            else if (result.error() == oidc::OidcProvider::kBrowserBindingUnavailable)
                binding_reason = "browser_binding_unavailable";
            // No display=/email= detail here — handle_callback failed before
            // claims were extracted (token exchange, signature, or
            // validate_claims rejection incl. the #1837 governance sub/iss
            // checks), so there is no human name to carry. Every OTHER
            // auth.oidc_login_failed / auth.sso_group_provision emission
            // below this point (claims successfully parsed) DOES carry it.
            spdlog::warn("OIDC callback failed: {}", result.error());
            audit_log(req, "auth.oidc_login_failed", "failure", {}, {},
                      binding_reason.empty() ? std::string{} : "reason=" + binding_reason);
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr},
                        {"error", binding_reason.empty() ? result.error() : binding_reason}},
                       {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        if (superseded) {
            // Same generic user-facing shape as every other callback failure; the audit detail
            // and the analytics event name it by a fixed token so an auditor can tell it from
            // an IdP failure. No claims are logged: nothing has been decided about this login.
            spdlog::warn("OIDC callback refused: a Settings save replaced the provider while "
                         "this sign-in was in flight");
            audit_log(req, "auth.oidc_login_failed", "failure", {}, {}, "reason=provider_replaced");
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "provider_replaced"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}})
                    .increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        auto& claims = result.value();
        auto email = claims.email.empty() ? claims.preferred_username : claims.email;
        auto display = claims.name.empty() ? email : claims.name;
        // The display name is an IdP-controlled label that matches and authorises nothing. A NUL
        // byte in it cannot be bound to a Postgres text parameter (the durable session write and
        // the identity write would both refuse the sign-in), so it is dropped here, once.
        std::erase(display, '\0');
        // #1837 — the STABLE authorization principal, not the mutable
        // display name: `sub` is only guaranteed unique per-issuer (RFC
        // 7519), so it must be scoped by `iss`. Two SSO users who happen to
        // share a display name (or one whose display name later changes)
        // must never collide onto — or silently migrate onto — the same
        // principal, which #1832's RBAC reconcile would otherwise make
        // destructive (one user's login deleting the other's group
        // memberships). ADR-2001 §5 — built through the single shared
        // helper, which is also what AuthManager::create_oidc_session uses,
        // so the two mint sites cannot drift apart.
        const std::string username = oidc::oidc_principal_id(claims.iss, claims.sub);
        const auto& admin_gid = admin_group_setting;

        // ADR-2001 §4 — the SAME externalId candidate value link formation
        // uses below (`link_oidc_login_to_scim`) — computed once here so the
        // deny-at-login backstop's reprovision check (governance U1) and
        // link formation can never drift onto different values.
        const std::string link_claim_value =
            scim_link_claim_setting == "oid" ? claims.oid : claims.sub;

        // ADR-2001 §4 — deny-at-login backstop, PRIMARY check. Runs before
        // every mutation below (group reconcile, session mint,
        // provision_sso_identity, the ADR-2001 §2 link/observation writes,
        // MFA amr seeding) so a denied login leaves no side effect behind —
        // a deprovisioned SCIM user must not be able to re-authenticate and
        // mint a fresh session just by round-tripping the IdP again.
        // `oidc_login_denied_deprovisioned` is fail-CLOSED: a ScimStore that
        // cannot answer denies, exactly like a resolved-inactive link or a
        // genuinely-orphaned (not re-provisioned) one. Emits the
        // BYTE-IDENTICAL `sso_failed` redirect the token-exchange-failure
        // branch above uses — no "deprovisioned"/oracle wording reaches the
        // browser; the reason (and, when known, the driving scim_id —
        // server-generated CSPRNG hex, never IdP input, so no
        // sanitize_detail_value needed) lives only in the server-side audit
        // row. Governance U6 fix: a store-unavailable DENY (`scim_id`
        // absent) is audited as `scim_store_unavailable`, never as
        // `linked_scim_resource_inactive` — the latter is fictional CC6.8
        // evidence when the store simply couldn't be asked.
        const auto primary = oidc::oidc_login_denied_deprovisioned(scim_store_, claims.iss,
                                                                   claims.sub, link_claim_value);
        if (const auto& decision = primary; decision.denied) {
            spdlog::warn("OIDC login denied for '{}': linked SCIM resource is deprovisioned",
                        ::yuzu::log_key_token(username));
            std::string deny_detail = decision.scim_id
                                          ? "reason=linked_scim_resource_inactive;scim_id=" +
                                                *decision.scim_id
                                          : "reason=scim_store_unavailable";
            audit_log_for_principal(req, "auth.oidc.deprovisioned_denied", "failure", username,
                                    "user", "User", username, deny_detail);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_deprovisioned_denied_total").increment();
                // #3069 split: the total above conflates a genuine
                // deprovision deny with a store-unavailable fail-closed
                // deny, which lets a Postgres outage inflate the counter
                // operators alert on. `decision.scim_id` is the SAME
                // predicate the audit `reason=` string above already
                // switches on — absent means the store couldn't be asked
                // (`scim_store_unavailable`), never a genuine deny.
                record_deprovision_deny_split(
                    m, "yuzu_auth_oidc_deprovisioned_denied_genuine_total",
                    "yuzu_auth_oidc_deprovisioned_denied_store_unavailable_total",
                    decision.scim_id.has_value());
                // Also bump the established general OIDC login counter so
                // dashboards keyed on it don't undercount during a deny
                // episode — every other /auth/callback failure path bumps
                // this series too.
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        // ADR-2001: a re-provisioned identity is about to have its orphaned link repointed, which
        // would let a credential that the deprovision did not revoke be used again. Revoke first, and
        // here: the revoke ends the principal's sessions too, so it must precede this login's
        // mint. A failed revoke REFUSES the sign-in and leaves the link orphaned: a session
        // minted now would sit outside the link, where the new resource's deprovision does not
        // look.
        const bool orphan_credentials_revoked = primary.reprovisioned_orphan;
        const auto refuse_link = [&](const std::string& reason, const std::string& suffix) {
            audit_log_for_principal(req, "auth.oidc_login_failed", "denied", username, "user",
                                    "User", username, "reason=" + reason + suffix);
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", reason}}, {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}})
                    .increment();
            }
            res.set_redirect("/login?error=sso_failed");
        };
        if (orphan_credentials_revoked && !revoke_before_relink(req, username)) {
            refuse_link("relink_revoke_failed", {});
            return;
        }

        // #1832 — reconcile IdP group memberships into the RBAC store BEFORE
        // minting a session, so a provisioning failure denies the login
        // outright (fail-closed) instead of granting a session under
        // stale/unreconciled roles. `reconcile_idp_memberships` writes
        // NAMESPACED group names (`entra:<gid>`, via
        // `RbacStore::namespaced_group_name`) — the confused-deputy fix: a
        // locally-created group can never collide with (or be impersonated
        // by) a same-named IdP group. It also DELETEs any of this user's
        // 'entra'-sourced memberships that were NOT re-asserted this login,
        // which is the deprovisioning-bypass fix — IdP-side group removal
        // now takes effect on the user's next SSO login instead of
        // accumulating forever. Local memberships are never touched.
        //
        // UP-1 hardening: reconciliation only runs when
        // `groups_claim_reconcilable(claims)` is true — i.e. the token
        // actually carried a `groups` key AND it was not replaced by an
        // Entra group-overage pointer. A user in >200 Entra groups gets
        // NEITHER of those, and treating the resulting empty `claims.groups`
        // as "this user is in zero groups" would DELETE every one of their
        // existing entra:-owned memberships on this login — silent mass
        // deprovisioning of a legitimate, heavily-grouped user. That case is
        // SKIPPED entirely (existing memberships left untouched; the login
        // itself still proceeds — this is fail-OPEN on membership, never on
        // authentication). See `docs/user-manual/authentication.md` "RBAC
        // Group Provisioning" (the real heading — keep this anchor in sync).
        if (rbac_store_) {
            if (!oidc::groups_claim_reconcilable(claims)) {
                const std::string reason =
                    claims.groups_overage ? "groups_overage" : "groups_absent";
                spdlog::info("OIDC group provisioning skipped for '{}': reason={}",
                             ::yuzu::log_key_token(username), reason);
                audit_log_for_principal(
                    req, "auth.sso_group_provision", "skipped", username, "user", "", "",
                    "reason=" + reason + ";source=entra" +
                        ";display=" + detail::sanitize_detail_value(display) +
                        ";email=" + detail::sanitize_detail_value(email));
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_sso_group_provision_total",
                              {{"source", "entra"}, {"result", "skipped"}})
                        .increment();
                }
            } else if (claims.groups.size() > RbacStore::kMaxIdpGroupsPerLogin) {
                spdlog::warn(
                    "OIDC group provisioning denied for '{}': {} asserted groups exceeds cap {}",
                    ::yuzu::log_key_token(username), claims.groups.size(), RbacStore::kMaxIdpGroupsPerLogin);
                audit_log_for_principal(
                    req, "auth.sso_group_provision", "error", username, "user", "", "",
                    "reason=group_count_exceeded;count=" +
                        std::to_string(claims.groups.size()) + ";source=entra" +
                        ";display=" + detail::sanitize_detail_value(display) +
                        ";email=" + detail::sanitize_detail_value(email));
                // cons-S2 — also emit the same failed-OIDC-login signal the
                // sibling token-exchange-failure branch emits above, so a
                // SIEM query counting failed OIDC logins by
                // `auth.oidc_login_failed` doesn't miss a provisioning-denied
                // login (this branch denies the login just as surely).
                audit_log_for_principal(
                    req, "auth.oidc_login_failed", "error", username, "user", "", "",
                    std::string("reason=group_count_exceeded") +
                        ";display=" + detail::sanitize_detail_value(display) +
                        ";email=" + detail::sanitize_detail_value(email));
                emit_event("auth.oidc_login_failed", req,
                          {{"source_ip", req.remote_addr},
                           {"username", username},
                           {"error", "group_count_exceeded"}},
                          {}, Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_sso_group_provision_total",
                              {{"source", "entra"}, {"result", "error"}})
                        .increment();
                }
                res.set_redirect("/login?error=sso_failed");
                return;
            } else {
                std::vector<std::pair<std::string, std::string>> asserted;
                asserted.reserve(claims.groups.size());
                for (const auto& gid : claims.groups)
                    asserted.emplace_back(gid, gid);

                auto reconciled =
                    rbac_store_->reconcile_idp_memberships(username, "entra", asserted);
                if (!reconciled) {
                    spdlog::warn("OIDC group provisioning failed for '{}': {}",
                                 ::yuzu::log_key_token(username),
                                 ::yuzu::log_key_token(reconciled.error()));
                    audit_log_for_principal(
                        req, "auth.sso_group_provision", "error", username, "user", "", "",
                        "reason=" + reconciled.error() + ";source=entra" +
                            ";display=" + detail::sanitize_detail_value(display) +
                            ";email=" + detail::sanitize_detail_value(email));
                    // cons-S2 — see the over-cap branch above.
                    audit_log_for_principal(
                        req, "auth.oidc_login_failed", "error", username, "user", "", "",
                        "reason=" + reconciled.error() +
                            ";display=" + detail::sanitize_detail_value(display) +
                            ";email=" + detail::sanitize_detail_value(email));
                    emit_event("auth.oidc_login_failed", req,
                              {{"source_ip", req.remote_addr},
                               {"username", username},
                               {"error", reconciled.error()}},
                              {}, Severity::kWarn);
                    if (auto* m = auth_mgr_.metrics_registry()) {
                        m->counter("yuzu_auth_sso_group_provision_total",
                                  {{"source", "entra"}, {"result", "error"}})
                            .increment();
                    }
                    res.set_redirect("/login?error=sso_failed");
                    return;
                }

                // cons-S3 — a no-op reconcile (nothing added or removed; the
                // asserted set exactly matched what was already on record)
                // writes no provisioning audit row. Every login after the
                // first steady-state one is typically a no-op; auditing each
                // would swamp the log with rows carrying no new information.
                if (reconciled->added + reconciled->removed > 0) {
                    audit_log_for_principal(
                        req, "auth.sso_group_provision", "ok", username, "user", "", "",
                        "source=entra;added=" + std::to_string(reconciled->added) +
                            ";removed=" + std::to_string(reconciled->removed) +
                            ";display=" + detail::sanitize_detail_value(display) +
                            ";email=" + detail::sanitize_detail_value(email));
                }
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_sso_group_provision_total",
                              {{"source", "entra"}, {"result", "ok"}})
                        .increment();
                }
            }
        }

        // PR3 / SOC 2 CC6.6 — seed the session's MFA-verified timestamp
        // when the IdP `amr` claim attests a multi-factor login. The
        // step-up gate (mfa_step_up.cpp) consumes this so an MFA'd SSO
        // session clears high-risk endpoints without a redundant local
        // prompt, while a single-factor SSO login is gated. Anchor the
        // proof to the IdP-asserted `iat` so a stale assertion still
        // re-prompts: a token issued `age` ago is treated as proven `age`
        // ago. Since HA WS-1/1a the proof timestamp IS wall-clock
        // (`system_clock`, durable rows, ADR-2002 §4), so `iat` seeds it
        // directly — the former steady-clock age-projection is gone. The
        // NTP-step resistance hard-invariant #5 asked for is now provided by
        // the short step-up window plus mfa_step_up.cpp's fail-closed guard
        // on a future-dated proof. A future `iat` (IdP clock ahead of ours)
        // is clamped to "now" so it can only ever shorten the window, never
        // extend it. `iat<=0` (missing/0) is NOT seeded — fabricating a fresh
        // window from a timestampless assertion would let a replayed
        // amr-without-iat token look fresh (governance UP-9); an un-seeded
        // OIDC session simply passes the step-up gate like any non-MFA SSO
        // identity.
        const bool amr_mfa_asserted = amr_asserts_mfa(claims.amr);
        std::chrono::system_clock::time_point mfa_at{};
        if (amr_mfa_asserted && claims.iat > 0) {
            const auto asserted =
                std::chrono::system_clock::from_time_t(static_cast<std::time_t>(claims.iat));
            const auto now = std::chrono::system_clock::now();
            mfa_at = (asserted > now) ? now : asserted; // clamp a future iat to "now"
        }

        // The administrator-group fact this sign-in records (#5182) is the one admin decision
        // the session is minted with, reported back by the mint: the configured group when the
        // session is admin, else empty. An absent groups claim, or an overage pointer in place
        // of the list, reaches here with an empty list, so it resolves user and records
        // nothing. A list of more than `RbacStore::kMaxIdpGroupsPerLogin` groups is refused
        // earlier when an `rbac_store_` exists; without one it reaches here and is compared
        // in full.
        std::string idp_admin_group;
        auto session_token =
            auth_mgr_.create_oidc_session(display, email, claims.sub, claims.iss, claims.groups,
                                          admin_gid, mfa_at, &idp_admin_group);

        // `create_oidc_session` returns an EMPTY token when the durable session row could not be
        // persisted (ADR-0007 fail-safe). That is a failed login, not a success: no session
        // cookie, no `auth.oidc_login` ok row and no ok counter for a session that does not exist.
        // Same shape as the sibling failure branches above (generic redirect, failure audit row,
        // error counter); the IdP-controlled username is folded in the log and never put in the
        // event.
        if (session_token.empty()) {
            spdlog::error("OIDC callback: session could not be created for '{}', login refused",
                          ::yuzu::log_key_token(username));
            audit_log_for_principal(req, "auth.oidc_login_failed", "failure", username, "user", "",
                                    "", "reason=session_create_failed");
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "session_create_failed"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}})
                    .increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        // Second provider check, with the lease still held (see the first check above): a Settings
        // save that replaced the provider while the group sync and the session write ran must not
        // leave a usable session behind. The session just minted is invalidated by its own token
        // (never `invalidate_user_sessions`, which would end the user's unrelated sessions) and no
        // cookie is set. The group sync that already ran is not undone; it reconciles to the IdP's
        // current claims and the next sign-in reconciles again. The audit row records whether the
        // durable delete persisted, as the post-mint SCIM re-check below does.
        {
            bool superseded_after_mint = false;
            {
                yuzu::server::oidc::OidcWriterGate::instance().reader_pass();
                std::shared_lock oidc_lock(oidc_mu_);
                superseded_after_mint = oidc_provider_.get() != provider.get();
            }
            provider = oidc::OidcProvider::Lease{};
            if (superseded_after_mint) {
                const bool persisted = auth_mgr_.invalidate_session(session_token);
                spdlog::warn("OIDC callback refused after the session was minted: a Settings "
                             "save replaced the provider while this sign-in was in flight for "
                             "'{}'{}",
                             ::yuzu::log_key_token(username),
                             persisted ? "" : " (the durable session delete failed)");
                // A session row existed for this principal, so the row names it (as the
                // session_create_failed refusal above does); `username` is the stable
                // issuer-scoped id, never an IdP free-text field.
                audit_log_for_principal(req, "auth.oidc_login_failed", "failure", username, "user",
                                        "", "",
                                        std::string("reason=provider_replaced;post_mint=true") +
                                            (persisted ? "" : ";db_persisted=false"));
                emit_event("auth.oidc_login_failed", req,
                           {{"source_ip", req.remote_addr}, {"error", "provider_replaced"}}, {},
                           Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}})
                        .increment();
                }
                res.set_redirect("/login?error=sso_failed");
                return;
            }
        }

        // #1852 — auto-provision a durable auth.db row for this stable
        // principal so JIT admin elevation has something to key on
        // (elevation_eligible / role survive across logins). Deliberately
        // called HERE, outside `create_oidc_session` — that method holds
        // `mu_` for the in-memory session map, and this performs
        // independent auth.db I/O that must not serialize behind it.
        //
        // #5182: the same write records the administrator-group fact of THIS sign-in
        // (`idp_admin_group`, empty when it resolved user). A failed write refuses the
        // sign-in: a demoting sign-in whose write failed would otherwise leave an earlier
        // administrator record in place. The session just minted is invalidated by its own
        // token (never `invalidate_user_sessions`, which would end the user's unrelated
        // sessions) and no cookie is set. An id the store cannot hold has no row, so the
        // sign-in proceeds as before.
        // Only the two outcomes below let the sign-in proceed; any other value refuses it, so
        // an outcome added later fails closed.
        auth::SsoAdminFactChange fact_change;
        const auto provisioned = auth_mgr_.provision_sso_identity(
            username, claims.iss, claims.sub, display, idp_admin_group, &fact_change);
        if (provisioned != auth::SsoProvisionOutcome::kOk &&
            provisioned != auth::SsoProvisionOutcome::kInvalidPrincipal) {
            const bool persisted = auth_mgr_.invalidate_session(session_token);
            spdlog::warn("OIDC callback refused after the session was minted: the identity "
                         "fact for '{}' could not be written{}",
                         ::yuzu::log_key_token(username),
                         persisted ? "" : " (the durable session delete failed)");
            // `fact=` is what this sign-in would have recorded: the write did not confirm, so
            // the stored record may still say otherwise.
            audit_log_for_principal(req, "auth.oidc_login_failed", "failure", username, "user", "",
                                    "",
                                    std::string("reason=identity_fact_write_failed;fact=") +
                                        (idp_admin_group.empty() ? "cleared" : "asserted") +
                                        (persisted ? "" : ";db_persisted=false"));
            emit_event("auth.oidc_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "identity_fact_write_failed"}},
                       {}, Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}})
                    .increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        // #5182: written here, before the checks below can still refuse the sign-in: the change
        // is already committed.
        audit_fact_change(username, idp_admin_group.empty() ? "user" : "admin", fact_change);

        // ADR-2001 §2/D2 — form a durable SCIM identity link (if the
        // configured link-claim value matches EXACTLY ONE active SCIM
        // resource) and ALWAYS record a login observation for EACH
        // candidate claim (sub AND oid — governance Gate 7 BLOCKING fix, the
        // D2 tripwire), regardless of whether a link formed. Goes through
        // ScimStore's own leased accessors — no AuthManager::mu_ is held
        // here (both create_oidc_session above and provision_sso_identity
        // have already returned, releasing their own internal locks).
        // A failed link WRITE never fails this login: the missing link is
        // caught later by the D2 detector (`observation_matches`) against
        // the observations written here. A failed READ of what decides the
        // write does (below): a later deprovision would not reach this
        // principal through a link that was silently skipped.
        //
        // `--oidc-scim-link-claim` (default "sub"; allow-list {sub, oid}
        // enforced fail-closed at boot, main.cpp) selects which validated
        // claim value is the SCIM externalId join key for LINK FORMATION
        // only. `claims.oid` is parsed unconditionally by
        // OidcProvider::parse_id_token but validated sub-equivalently by
        // validate_claims ONLY when it is the configured link claim — safe
        // to pass through unconditionally here because
        // `link_oidc_login_to_scim` re-sanitizes every candidate claim
        // before trusting it into a durable observation row.
        bool relink_withheld = false;
        if (!oidc::link_oidc_login_to_scim(scim_store_, claims.iss, claims.sub, claims.oid,
                                           link_claim_value, auth_mgr_.metrics_registry(),
                                           orphan_credentials_revoked, &relink_withheld)) {
            // The session was minted above: end it by its own token, set no cookie. A link that
            // became orphaned after the revoke decision is refused as an unrun revoke; the
            // next sign-in sees the orphan and revokes first.
            const bool persisted = auth_mgr_.invalidate_session(session_token);
            refuse_link(relink_withheld ? "relink_revoke_failed" : "identity_link_read_failed",
                        persisted ? "" : ";db_persisted=false");
            return;
        }

        // ADR-2001 §4 — deny-at-login backstop, POST-MINT RE-CHECK (the
        // codex-caught check-then-mint race, user-approved). The primary
        // check above ran before this login's own mint; a concurrent SCIM
        // deactivate/DELETE could have landed in the window between that
        // check and `create_oidc_session` above. Re-resolve the SAME
        // decision via the SAME helper (same `link_claim_value`, so the
        // governance U1 reprovision check stays consistent between the two
        // calls) and, if it has now flipped to DENY, invalidate the session
        // just minted rather than hand it out — this self-heals the race
        // without holding a cross-store lock over the mint (which would
        // violate the no-lease-across-sibling-store discipline, ADR-2001
        // §3). Runs BEFORE the Set-Cookie header below so a denied login
        // never reaches the browser with a live cookie.
        if (auto decision = oidc::oidc_login_denied_deprovisioned(scim_store_, claims.iss,
                                                                   claims.sub, link_claim_value);
            decision.denied) {
            spdlog::warn("OIDC login denied for '{}' on post-mint re-check: linked SCIM resource "
                        "is deprovisioned (concurrent deprovision race)",
                        ::yuzu::log_key_token(username));
            auto revoke_result = auth_mgr_.invalidate_user_sessions(username);
            // Governance U6 fix: a store-unavailable DENY (`scim_id` absent)
            // is audited as `scim_store_unavailable`, never as
            // `linked_scim_resource_inactive` (fictional CC6.8 evidence on a
            // mere outage) — mirrors the primary check's reason string.
            std::string recheck_detail = decision.scim_id
                                             ? "reason=linked_scim_resource_inactive;scim_id=" +
                                                   *decision.scim_id
                                             : "reason=scim_store_unavailable";
            recheck_detail += ";post_mint_recheck=true;sessions_invalidated=" +
                              std::to_string(revoke_result.count);
            if (!revoke_result.db_persisted) {
                // RevokeResult's contract (auth.hpp): a "success" audit row
                // that hides a DB persistence failure produces fictional
                // CC6.3/CC6.6 evidence — surface it in the row itself.
                recheck_detail += ";db_persisted=false";
            }
            audit_log_for_principal(req, "auth.oidc.deprovisioned_denied", "failure", username,
                                    "user", "User", username, recheck_detail);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_oidc_deprovisioned_denied_total").increment();
                // #3069 split — see the primary check above; same
                // `decision.scim_id` predicate the recheck's `reason=`
                // string already switches on.
                record_deprovision_deny_split(
                    m, "yuzu_auth_oidc_deprovisioned_denied_genuine_total",
                    "yuzu_auth_oidc_deprovisioned_denied_store_unavailable_total",
                    decision.scim_id.has_value());
                // Also bump the established general OIDC login counter — see
                // the primary check above.
                m->counter("yuzu_auth_oidc_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_redirect("/login?error=sso_failed");
            return;
        }

        res.set_header("Set-Cookie", "yuzu_session=" + session_token + session_cookie_attrs());

        // Explicit-principal audit row — request lands at /auth/callback
        // with no session cookie yet, so the default resolve_session
        // path would leave principal empty (Gate 4 consistency B3). Use
        // the STABLE `username` (#1837: "oidc:<iss>#<sub>") as the
        // canonical audit principal — never the mutable display name, or
        // an IdP-side rename would sever the audit trail's identity
        // linkage across logins. Role is resolved from the freshly-minted
        // session — for the audit row we re-validate to capture the
        // role the user actually holds (group-mapping may have made
        // them admin).
        auto effective_role = auth_mgr_.validate_session(session_token, auth::SessionTouch::kSlide)
                                  .transform([](const auth::Session& s) {
                                      return auth::role_to_string(s.role);
                                  })
                                  .value_or(std::string{"user"});
        // Record whether the IdP attested MFA (the `amr` decision) in the
        // audit detail so the CC6.6 "was this privileged SSO login MFA-
        // verified" question is answerable from Yuzu's own chain without
        // cross-referencing IdP logs (governance compliance-S2). Also carry
        // the human-readable `display`/`email` in the detail string (never
        // in the principal field) so a SIEM operator can see both the
        // stable identity and a readable name for the same row.
        // #1830.2: when the login resolved to admin, also name the granting
        // group — mirrors the SAML admin audit detail so a reviewer can see
        // WHY this OIDC login is admin without cross-referencing boot flags.
        // cons-N1: leading "auth_source=oidc;" mirrors SAML's leading
        // "auth_source=saml;" token.
        //
        // `display`/`email` are IdP-supplied — `detail::sanitize_detail_value()`
        // is applied to prevent `;`/`=`/newlines/control bytes/markup from
        // corrupting this flat "k=v;k=v" detail string's SIEM parsing or
        // causing stored XSS if rendered unescaped. The stable `username`
        // principal (`oidc:<iss>#<sub>`) is NOT sanitized here — it is the
        // audit KEY, not a detail value, and is never embedded in `detail`.
        auto oidc_audit_detail = std::string("auth_source=oidc;amr_mfa_asserted=") +
                                 (amr_mfa_asserted ? "true" : "false") +
                                 ";display=" + detail::sanitize_detail_value(display) +
                                 ";email=" + detail::sanitize_detail_value(email);
        if (effective_role == auth::role_to_string(auth::Role::admin)) {
            oidc_audit_detail += ";admin_group=" + admin_gid;
        }
        audit_log_for_principal(
            req, "auth.oidc_login", "ok", username, effective_role, "User", username,
            oidc_audit_detail);
        emit_event("auth.oidc_login", req,
                   {{"source_ip", req.remote_addr},
                    {"username", username},
                    {"auth_method", "oidc"},
                    {"amr_mfa_asserted", amr_mfa_asserted},
                    {"oidc_sub", detail::sanitize_detail_value(claims.sub)},
                    {"email", detail::sanitize_detail_value(email)},
                    {"name", detail::sanitize_detail_value(claims.name)}});
        if (auto* m = auth_mgr_.metrics_registry()) {
            // #1828.2: mirror the SAML login counter — role sourced from the
            // same effective_role already resolved for the audit row above.
            m->counter("yuzu_auth_oidc_login_total", {{"result", "ok"}, {"role", effective_role}})
                .increment();
        }

        // Sign-in stays on Home (the signed-in panel offers "Open Dashboard"): the
        // landing page is where every sign-in ends, password or federated.
        res.set_redirect("/home");
    });

    // -- SAML 2.0 SSO endpoints ------------------------------------------------
    //
    // N4 safety: SamlProvider::is_enabled() returns false on Windows and whenever
    // the required config is incomplete — both routes fail-closed to 404.
    //
    // RelayState open-redirect safety: only same-origin relative paths are
    // accepted (starts with '/' but NOT '//').  All other values fall back to '/'.

    sink.Get("/auth/saml/start", [this](const httplib::Request& req, httplib::Response& res) {
        const auto cid = detail::make_correlation_id();
        res.set_header("X-Correlation-Id", cid);
        if (!saml_provider_ || !saml_provider_->is_enabled()) {
            res.status = 404;
            res.set_content(detail::error_json_a4(404, "SAML not configured", cid),
                            "application/json");
            return;
        }

        // Optional RelayState (return-to path passed through the IdP round-trip).
        // The redirect target is validated in /saml/acs — here we pass it verbatim
        // to the AuthnRequest and it bounces back as the POST body RelayState.
        auto relay_state = req.get_param_value("RelayState");
        // build_authn_request can throw under crypto/allocation failure (deflate,
        // RNG, SHA-256); catch so we return a clean A4 500 rather than an
        // uncaught exception that httplib would surface as a non-A4 500.
        std::string authn_url;
        std::string authn_cookie_secret;
        try {
            auto authn = saml_provider_->build_authn_request(relay_state);
            authn_url           = authn.url;
            authn_cookie_secret = authn.cookie_secret;
        } catch (const std::exception& e) {
            res.status = 500;
            res.set_content(detail::error_json_a4(500, "Failed to build SAML AuthnRequest", cid),
                            "application/json");
            spdlog::error("SAML /auth/saml/start: build_authn_request threw: {}", e.what());
            // Count SP-initiated failures the same way the ACS paths do, so the
            // signing-failure leg is not the one SAML-login failure mode absent
            // from yuzu_auth_saml_login_total.
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            return;
        }
        if (authn_url.empty()) {
            res.status = 500;
            res.set_content(detail::error_json_a4(500, "Failed to build SAML AuthnRequest", cid),
                            "application/json");
            // An empty URL is the per-request signing-failure signal
            // (build_authn_request returns {} rather than emit an unsigned
            // redirect once an SP signing key is configured).
            spdlog::error("SAML /auth/saml/start: build_authn_request returned empty URL");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            return;
        }
        // Set the browser-binding cookie so the ACS can verify this browser
        // initiated the login.  __Host- prefix enforces host-lock + Secure +
        // Path=/ (cannot be set with a Domain attribute).  SameSite=None is
        // REQUIRED because the IdP delivers the assertion via a cross-site POST
        // directly to /saml/acs; Lax would suppress the cookie on that POST.
        // Max-Age=600 matches kRequestTtl (10 minutes) so the cookie expires
        // when the pending request does.
        res.set_header("Set-Cookie",
            "__Host-yuzu_saml_bind=" + authn_cookie_secret +
            "; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=600");
        res.set_redirect(authn_url);
    });

    sink.Post("/saml/acs", [this](const httplib::Request& req, httplib::Response& res) {
        if (!saml_provider_ || !saml_provider_->is_enabled()) {
            res.status = 404;
            const auto cid = detail::make_correlation_id();
            res.set_header("X-Correlation-Id", cid);
            res.set_content(detail::error_json_a4(404, "SAML not configured", cid),
                            "application/json");
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            return;
        }

        // Clear-cookie string used on both success and failure paths.
        // Expiring the __Host- cookie immediately after use is defence-in-depth:
        // even if an attacker extracts it, it is single-use (validated_response
        // erases the pending entry on any match or mismatch).
        static const std::string kBindCookieClear =
            "__Host-yuzu_saml_bind=; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=0";

        // ── Forced-login CSRF guard: browser-binding cookie must be present ────
        // The binding cookie is set by GET /auth/saml/start and is HttpOnly +
        // SameSite=None + __Host-.  A CSRF-injected ACS POST from a victim's
        // browser will NOT carry this cookie (the victim never initiated a login),
        // so absence is an unambiguous forced-login attempt.
        // Use find_cookie_value (boundary-aware) so a cookie named
        // "foo__Host-yuzu_saml_bind" cannot shadow our binding cookie.
        std::string binding_cookie;
        {
            const auto cookie_hdr = req.get_header_value("Cookie");
            binding_cookie = find_cookie_value(cookie_hdr, "__Host-yuzu_saml_bind");
        }
        if (binding_cookie.empty()) {
            spdlog::warn("SAML ACS: missing binding cookie — forced-login attempt rejected");
            audit_log(req, "auth.saml_login_failed", "error", {}, {},
                      "missing binding cookie");
            emit_event("auth.saml_login_failed", req,
                       {{"source_ip", req.remote_addr},
                        {"error", "missing binding cookie"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            // Clear any stale binding cookie (belt-and-suspenders: may be absent,
            // but Max-Age=0 on a non-existent cookie is a harmless no-op per RFC 6265).
            res.set_header("Set-Cookie", kBindCookieClear);
            res.set_redirect("/login?error=saml");
            return;
        }

        // Reject oversized POST bodies before any parsing — 1 MiB cap (N5: DoS guard).
        // A legitimate SAML Response with a signed assertion is well under 64 KiB;
        // 1 MiB gives generous headroom while preventing a plaintext amplification attack
        // via an enormous fake SAMLResponse field.
        static constexpr std::size_t kSamlMaxBodyBytes = 1048576; // 1 MiB
        if (req.body.size() > kSamlMaxBodyBytes) {
            spdlog::warn("SAML ACS: oversized POST body ({} bytes) rejected", req.body.size());
            audit_log(req, "auth.saml_login_failed", "error", {}, {}, "oversize");
            emit_event("auth.saml_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "oversize"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_header("Set-Cookie", kBindCookieClear);
            res.set_redirect("/login?error=saml");
            return;
        }

        // HTTP-POST binding: SAMLResponse and RelayState are form fields.
        auto saml_response_b64 = extract_form_value(req.body, "SAMLResponse");
        auto relay_state       = extract_form_value(req.body, "RelayState");

        if (saml_response_b64.empty()) {
            audit_log(req, "auth.saml_login_failed", "error", {}, {}, "missing SAMLResponse");
            emit_event("auth.saml_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "missing SAMLResponse"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_header("Set-Cookie", kBindCookieClear);
            res.set_redirect("/login?error=saml");
            return;
        }

        // validate_response verifies cryptographic signature + conditions +
        // InResponseTo + browser-binding (SHA-256(cookie) == stored hash).
        // Both validate_response and create_saml_session can throw under
        // crypto/allocation/DB failure; catch so an exception yields the same
        // clean redirect-to-login as an ordinary validation failure rather than
        // an uncaught exception surfacing as a non-A4 500.
        std::string saml_name_id;
        std::string saml_principal; // ADR-2001 PR4a stable principal — saml::saml_principal_id
        std::string session_token;
        // cons-NICE: mirror the OIDC call site's provider-presence ternary
        // (defense-in-depth — saml_provider_ is always non-null on this
        // handler's path since routes 404 without it, but this keeps the two
        // call sites structurally identical for future refactors). Hoisted
        // outside the try block so the post-login audit row (comp-S1 / UP-5,
        // below) can also reference it.
        auto saml_admin_gid = saml_provider_ ? cfg_.saml_admin_group : std::string{};
        // ADR-2001 PR4a — the operator-configured, boot-validated IdP
        // entityID (already verified by validate_response below to equal
        // the assertion's signed <saml:Issuer>). This is the single-IdP
        // precondition the SAML principal/link design relies on.
        const std::string& saml_entity_id = cfg_.saml_idp_entity_id;
        try {
            auto result = saml_provider_->validate_response(saml_response_b64, binding_cookie);
            if (!result) {
                // The error text embeds IdP-document attribute values (unsigned StatusCode,
                // Assertion ID): neutralise for the log, bound + fold for the audit detail.
                const std::string saml_err_safe = detail::neutralise_saml_error(result.error());
                spdlog::warn("SAML ACS validation failed: {}", ::yuzu::log_key_token(result.error()));
                audit_log(req, "auth.saml_login_failed", "error", {}, {}, saml_err_safe);
                emit_event("auth.saml_login_failed", req,
                           {{"source_ip", req.remote_addr}, {"error", saml_err_safe}}, {},
                           Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }
            saml_name_id  = result.value().name_id;
            // Namespace hygiene: a malicious/misconfigured IdP could assert a
            // NameID inside the reserved `engine:` namespace. It would NOT
            // bypass RBAC (the engine gate keys on principal_kind, not the
            // prefix — this SAML session is principal_kind="human"), but it
            // would pollute the reserved namespace and mislead audit logs with
            // an engine-looking human session. Reject before minting.
            if (saml_name_id.starts_with("engine:")) {
                spdlog::warn("SAML login rejected: NameID is in the reserved 'engine:' namespace");
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}})
                        .increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }

            // ADR-2001 PR4a — sanitise both NameID and entity_id BEFORE
            // either enters the stable principal (the durable RBAC/session
            // key) or the saml_identity_links store, mirroring
            // OidcProvider::validate_claims' sub/oid rule exactly. A
            // malformed value fails the login outright (fail-closed) rather
            // than being sanitised-and-continued — same posture OIDC takes
            // for the same class of durable-join-key input.
            if (!saml::is_valid_saml_component(saml_name_id) ||
                !saml::is_valid_saml_component(saml_entity_id)) {
                spdlog::warn("SAML login rejected: NameID or entity_id failed sanitation");
                audit_log(req, "auth.saml_login_failed", "error", {}, {},
                          "NameID or entity_id failed sanitation");
                emit_event("auth.saml_login_failed", req,
                           {{"source_ip", req.remote_addr},
                            {"error", "NameID or entity_id failed sanitation"}},
                           {}, Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}})
                        .increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }

            saml_principal = saml::saml_principal_id(saml_entity_id, saml_name_id);

            // ADR-2001 §4 (PR4b) — deny-at-login backstop, PRIMARY check.
            // Runs before every mutation below (link formation, session
            // mint) so a denied login leaves no side effect behind — a
            // deprovisioned SCIM user must not be able to re-authenticate
            // and mint a fresh session just by round-tripping the IdP
            // again. `saml_login_denied_deprovisioned` is fail-CLOSED: a
            // ScimStore that cannot answer denies, exactly like a
            // resolved-inactive link or a genuinely-orphaned (not
            // re-provisioned) one. Emits the BYTE-IDENTICAL
            // `/login?error=saml` redirect every other SAML failure branch
            // above uses — no "deprovisioned"/oracle wording reaches the
            // browser; the reason (and, when known, the driving scim_id —
            // server-generated CSPRNG hex, never IdP input, so no
            // sanitize_detail_value needed) lives only in the server-side
            // audit row. Mirrors the OIDC primary check's U6 fix: a
            // store-unavailable DENY (`scim_id` absent) is audited as
            // `scim_store_unavailable`, never as
            // `linked_scim_resource_inactive` — the latter is fictional
            // CC6.8 evidence when the store simply couldn't be asked.
            const auto primary =
                saml::saml_login_denied_deprovisioned(scim_store_, saml_entity_id, saml_name_id);
            if (const auto& decision = primary; decision.denied) {
                spdlog::warn("SAML login denied for '{}': linked SCIM resource is deprovisioned",
                            ::yuzu::log_key_token(saml_principal));
                std::string deny_detail = decision.scim_id
                                              ? "reason=linked_scim_resource_inactive;scim_id=" +
                                                    *decision.scim_id
                                              : "reason=scim_store_unavailable";
                audit_log_for_principal(req, "auth.saml.deprovisioned_denied", "failure",
                                        saml_principal, "user", "User", saml_principal,
                                        deny_detail);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_deprovisioned_denied_total").increment();
                    // #3069 split: same predicate the audit `reason=`
                    // string above already switches on — see the OIDC
                    // primary check for the full rationale.
                    record_deprovision_deny_split(
                        m, "yuzu_auth_saml_deprovisioned_denied_genuine_total",
                        "yuzu_auth_saml_deprovisioned_denied_store_unavailable_total",
                        decision.scim_id.has_value());
                    // Also bump the established general SAML login counter
                    // so dashboards keyed on it don't undercount during a
                    // deny episode — every other /saml/acs failure path
                    // bumps this series too.
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }

            // SAML fine-grained RBAC — parity with the OIDC block above
            // (`#1832`, ~2531-2634): reconcile the configured
            // `--saml-group-attribute`'s asserted values into the RBAC store
            // under source "saml" BEFORE minting the session, so a
            // provisioning failure denies the login outright (fail-closed)
            // instead of granting a session under stale/unreconciled roles.
            // Runs AFTER the PR4b primary deny check and BEFORE both link
            // formation and create_saml_session, so a reconcile-deny leaves
            // no link-write or session side effect behind.
            //
            // Only runs when `rbac_store_` is present AND a group attribute
            // is configured — otherwise this is a no-op and the coarse
            // `--saml-admin-group` role (create_saml_session, below) is the
            // only mechanism in play, exactly as before this change.
            //
            // SAML cannot distinguish "group attribute absent from the
            // assertion" from "attribute present, zero values" — both yield
            // an empty `result.value().groups`. Unlike OIDC (which has an
            // explicit `groups_claim_reconcilable` signal from the token),
            // reconciling an empty SAML group set would DELETE every one of
            // this user's `saml:`-sourced memberships (deprovision-to-zero),
            // so an empty asserted set is SKIPPED entirely — the SCIM
            // deprovision chokepoint (PR4a/PR4b above) remains the only full
            // deprovisioning path here.
            if (rbac_store_ && !cfg_.saml_group_attribute.empty()) {
                const auto& asserted_groups = result.value().groups;
                if (asserted_groups.empty()) {
                    spdlog::info("SAML group provisioning skipped for '{}': no groups asserted",
                                ::yuzu::log_key_token(saml_principal));
                    audit_log_for_principal(
                        req, "auth.sso_group_provision", "skipped", saml_principal, "user", "User",
                        saml_principal, "reason=groups_absent;source=saml");
                    if (auto* m = auth_mgr_.metrics_registry()) {
                        m->counter("yuzu_auth_sso_group_provision_total",
                                  {{"source", "saml"}, {"result", "skipped"}})
                            .increment();
                    }
                } else if (result.value().group_cap_truncated) {
                    // Fail-closed: the verifier's `groups` vector is already
                    // a TRUNCATED view once the assertion carried more than
                    // `saml::kMaxGroupValues` (200) values — reconciling it
                    // would false-deprovision every membership beyond the
                    // cap. Deny the login instead, mirroring OIDC's
                    // group_count_exceeded branch.
                    spdlog::warn(
                        "SAML group provisioning denied for '{}': asserted groups exceeded cap {}",
                        ::yuzu::log_key_token(saml_principal), saml::kMaxGroupValues);
                    audit_log_for_principal(
                        req, "auth.sso_group_provision", "error", saml_principal, "user", "User",
                        saml_principal, "reason=group_count_exceeded;source=saml");
                    audit_log_for_principal(
                        req, "auth.saml_login_failed", "error", saml_principal, "user", "User",
                        saml_principal, "reason=group_count_exceeded");
                    emit_event("auth.saml_login_failed", req,
                              {{"source_ip", req.remote_addr},
                               {"username", saml_principal},
                               {"error", "group_count_exceeded"}},
                              {}, Severity::kWarn);
                    if (auto* m = auth_mgr_.metrics_registry()) {
                        m->counter("yuzu_saml_group_cap_truncated_total").increment();
                        m->counter("yuzu_auth_sso_group_provision_total",
                                  {{"source", "saml"}, {"result", "error"}})
                            .increment();
                        m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
                    }
                    res.set_header("Set-Cookie", kBindCookieClear);
                    res.set_redirect("/login?error=saml");
                    return;
                } else {
                    std::vector<std::pair<std::string, std::string>> asserted;
                    asserted.reserve(asserted_groups.size());
                    for (const auto& gid : asserted_groups)
                        asserted.emplace_back(gid, gid);

                    auto reconciled =
                        rbac_store_->reconcile_idp_memberships(saml_principal, "saml", asserted);
                    if (!reconciled) {
                        spdlog::warn("SAML group provisioning failed for '{}': {}",
                                     ::yuzu::log_key_token(saml_principal),
                                     ::yuzu::log_key_token(reconciled.error()));
                        audit_log_for_principal(
                            req, "auth.sso_group_provision", "error", saml_principal, "user",
                            "User", saml_principal,
                            "reason=" + reconciled.error() + ";source=saml");
                        audit_log_for_principal(
                            req, "auth.saml_login_failed", "error", saml_principal, "user", "User",
                            saml_principal, "reason=" + reconciled.error());
                        emit_event("auth.saml_login_failed", req,
                                  {{"source_ip", req.remote_addr},
                                   {"username", saml_principal},
                                   {"error", reconciled.error()}},
                                  {}, Severity::kWarn);
                        if (auto* m = auth_mgr_.metrics_registry()) {
                            m->counter("yuzu_auth_sso_group_provision_total",
                                      {{"source", "saml"}, {"result", "error"}})
                                .increment();
                            m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
                        }
                        res.set_header("Set-Cookie", kBindCookieClear);
                        res.set_redirect("/login?error=saml");
                        return;
                    }

                    // Mirrors OIDC's cons-S3: a no-op reconcile (nothing
                    // added or removed) writes no provisioning audit row —
                    // every login after the first steady-state one is
                    // typically a no-op.
                    if (reconciled->added + reconciled->removed > 0) {
                        audit_log_for_principal(
                            req, "auth.sso_group_provision", "ok", saml_principal, "user", "User",
                            saml_principal,
                            "source=saml;added=" + std::to_string(reconciled->added) +
                                ";removed=" + std::to_string(reconciled->removed));
                    }
                    if (auto* m = auth_mgr_.metrics_registry()) {
                        m->counter("yuzu_auth_sso_group_provision_total",
                                  {{"source", "saml"}, {"result", "ok"}})
                            .increment();
                    }
                }
            }

            // ADR-2001 PR4a — form a durable SCIM<->SAML identity link when
            // the NameID Format is stable (see saml_scim_link.hpp), BEFORE
            // minting the session. A failed link or observation write never
            // fails this login; a failed read of what decides the link write
            // refuses it (below). No AuthManager::mu_ is held across this
            // ScimStore call (mint happens next, after this returns).
            //
            // ADR-2001 #3072 — the typed outcome drives per-outcome
            // observability; `lookup_store_error` (a failed read of what
            // decides the link write) and `orphan_relink_withheld` (an
            // orphaned link that no revoke covered) also refuse the sign-in,
            // before any session is minted. Every other outcome proceeds. `linked`/
            // `not_linkable`/`link_write_error` add no login-time audit row
            // (`link_write_error` still bumps
            // yuzu_scim_saml_link_write_failures_total inside
            // link_saml_login_to_scim itself).
            // Revoke before an orphaned link is repointed, and refuse the sign-in when the
            // revoke fails (see the OIDC site); only a linkable NameID Format repoints.
            const bool orphan_credentials_revoked =
                primary.reprovisioned_orphan &&
                saml::is_linkable_name_id_format(result.value().name_id_format);
            const auto refuse_link = [&](const std::string& reason) {
                audit_log_for_principal(req, "auth.saml_login_failed", "denied", saml_principal,
                                        "user", "User", saml_principal, "reason=" + reason);
                emit_event("auth.saml_login_failed", req,
                           {{"source_ip", req.remote_addr},
                            {"username", saml_principal},
                            {"error", reason}},
                           {}, Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_login_total",
                               {{"result", "error"}, {"role", "none"}})
                        .increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
            };
            if (orphan_credentials_revoked && !revoke_before_relink(req, saml_principal)) {
                refuse_link("relink_revoke_failed");
                return;
            }
            auto link_outcome = saml::link_saml_login_to_scim(
                scim_store_, saml_entity_id, saml_name_id, result.value().name_id_format,
                auth_mgr_.metrics_registry(), orphan_credentials_revoked);
            switch (link_outcome) {
            case saml::SamlScimLinkOutcome::no_active_match:
                audit_log_for_principal(
                    req, "auth.saml.link_unmatched", "failure", saml_principal, "user", "User",
                    saml_principal,
                    "reason=no_active_external_id_match;name_id_format=" +
                        detail::sanitize_detail_value(result.value().name_id_format));
                if (auto* m = auth_mgr_.metrics_registry())
                    m->counter("yuzu_scim_saml_link_unmatched_total").increment();
                break;
            case saml::SamlScimLinkOutcome::ambiguous_match:
                // A SEPARATE counter from the plain-unmatched case above —
                // an ambiguous externalId (more than one active SCIM
                // resource sharing it) is a distinct, more actionable
                // misconfiguration than ordinary IdP/SCIM drift and must
                // stay distinguishable in metrics (task spec).
                audit_log_for_principal(
                    req, "auth.saml.link_unmatched", "failure", saml_principal, "user", "User",
                    saml_principal,
                    "reason=ambiguous_active_external_id_match;name_id_format=" +
                        detail::sanitize_detail_value(result.value().name_id_format));
                if (auto* m = auth_mgr_.metrics_registry())
                    m->counter("yuzu_scim_saml_link_ambiguous_total").increment();
                break;
            case saml::SamlScimLinkOutcome::lookup_store_error:
                audit_log_for_principal(req, "auth.saml.link_lookup_failed", "failure",
                                        saml_principal, "user", "User", saml_principal,
                                        "reason=scim_store_unavailable");
                if (auto* m = auth_mgr_.metrics_registry())
                    m->counter("yuzu_scim_saml_link_lookup_failures_total").increment();
                refuse_link("identity_link_read_failed");
                return;
            // The link became orphaned after the deny check above, so no revoke ran for this
            // sign-in: refuse it as an unrun revoke. The next sign-in sees the orphan and
            // revokes first.
            case saml::SamlScimLinkOutcome::orphan_relink_withheld:
                refuse_link("relink_revoke_failed");
                return;
            case saml::SamlScimLinkOutcome::linked:
            case saml::SamlScimLinkOutcome::not_linkable:
            case saml::SamlScimLinkOutcome::link_write_error:
                break; // no new login-time audit row
            }

            // Write the durable `auth.users` row of this stable principal (the OIDC callback's
            // `provision_sso_identity` twin), so the account state a service-scoped token is
            // bounded by is readable for a SAML creator as for an OIDC one. It runs BEFORE the
            // session is minted, so a failed write leaves no session behind to undo, and it stays
            // outside `create_saml_session` for the same lock-ordering reason (that call persists
            // the session under `mu_`; this is independent auth-store I/O). Only the two outcomes
            // below let the sign-in proceed; any other value refuses it, so an outcome added
            // later fails closed. An id the store cannot hold has no row and the sign-in proceeds.
            {
                const auto provisioned = auth_mgr_.provision_saml_identity(
                    saml_principal, saml_entity_id, saml_name_id,
                    // Never the email: it is only a session display fallback, and this row
                    // outlives the session.
                    !result.value().display_name.empty() ? result.value().display_name
                                                         : saml_name_id);
                if (provisioned != auth::SsoProvisionOutcome::kOk &&
                    provisioned != auth::SsoProvisionOutcome::kInvalidPrincipal) {
                    spdlog::warn("SAML callback refused before a session was minted: the "
                                 "identity row for '{}' could not be written",
                                 ::yuzu::log_key_token(saml_principal));
                    audit_log_for_principal(req, "auth.saml_login_failed", "error", saml_principal,
                                            "user", "User", saml_principal,
                                            "reason=identity_fact_write_failed");
                    emit_event("auth.saml_login_failed", req,
                               {{"source_ip", req.remote_addr},
                                {"username", saml_principal},
                                {"error", "identity_fact_write_failed"}},
                               {}, Severity::kWarn);
                    if (auto* m = auth_mgr_.metrics_registry())
                        m->counter("yuzu_auth_saml_login_total",
                                   {{"result", "error"}, {"role", "none"}})
                            .increment();
                    res.set_header("Set-Cookie", kBindCookieClear);
                    res.set_redirect("/login?error=saml");
                    return;
                }
            }

            session_token = auth_mgr_.create_saml_session(
                saml_name_id, saml_entity_id, result.value().groups, saml_admin_gid,
                result.value().display_name, result.value().email);

            // `create_saml_session` returns an EMPTY token when the durable session row could not
            // be persisted (ADR-0007 fail-safe). That is a failed sign-in, as in the OIDC
            // callback: no session cookie, no `auth.saml_login` ok row, no ok counter.
            if (session_token.empty()) {
                spdlog::error("SAML callback: session could not be created for '{}', login refused",
                              ::yuzu::log_key_token(saml_principal));
                audit_log_for_principal(req, "auth.saml_login_failed", "error", saml_principal,
                                        "user", "User", saml_principal,
                                        "reason=session_create_failed");
                emit_event("auth.saml_login_failed", req,
                           {{"source_ip", req.remote_addr},
                            {"username", saml_principal},
                            {"error", "session_create_failed"}},
                           {}, Severity::kWarn);
                if (auto* m = auth_mgr_.metrics_registry())
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}})
                        .increment();
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }

            // ADR-2001 §4 (PR4b) — deny-at-login backstop, POST-MINT
            // RE-CHECK (the codex-caught check-then-mint race, mirrors the
            // OIDC side). The primary check above ran before this login's
            // own mint; a concurrent SCIM deactivate/DELETE could have
            // landed in the window between that check and
            // `create_saml_session` above. Re-resolve the SAME decision via
            // the SAME helper and, if it has now flipped to DENY,
            // invalidate the session just minted rather than hand it out —
            // this self-heals the race without holding a cross-store lock
            // over the mint. Runs BEFORE the Set-Cookie header below so a
            // denied login never reaches the browser with a live cookie.
            // `saml_principal` is exactly the `username` `create_saml_session`
            // minted the session under (`saml::saml_principal_id(entity_id,
            // name_id)` — see `AuthManager::create_saml_session`), so it is
            // the correct key to invalidate.
            if (auto decision =
                    saml::saml_login_denied_deprovisioned(scim_store_, saml_entity_id, saml_name_id);
                decision.denied) {
                spdlog::warn("SAML login denied for '{}' on post-mint re-check: linked SCIM "
                            "resource is deprovisioned (concurrent deprovision race)",
                            ::yuzu::log_key_token(saml_principal));
                auto revoke_result = auth_mgr_.invalidate_user_sessions(saml_principal);
                // Mirrors the OIDC side's U6 fix: a store-unavailable DENY
                // (`scim_id` absent) is audited as `scim_store_unavailable`,
                // never as `linked_scim_resource_inactive` (fictional
                // CC6.8 evidence on a mere outage) — mirrors the primary
                // check's reason string.
                std::string recheck_detail = decision.scim_id
                                                 ? "reason=linked_scim_resource_inactive;scim_id=" +
                                                       *decision.scim_id
                                                 : "reason=scim_store_unavailable";
                recheck_detail += ";post_mint_recheck=true;sessions_invalidated=" +
                                  std::to_string(revoke_result.count);
                if (!revoke_result.db_persisted) {
                    // RevokeResult's contract (auth.hpp): a "success" audit
                    // row that hides a DB persistence failure produces
                    // fictional CC6.3/CC6.6 evidence — surface it in the
                    // row itself.
                    recheck_detail += ";db_persisted=false";
                }
                audit_log_for_principal(req, "auth.saml.deprovisioned_denied", "failure",
                                        saml_principal, "user", "User", saml_principal,
                                        recheck_detail);
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_saml_deprovisioned_denied_total").increment();
                    // #3069 split — see the primary check above; same
                    // `decision.scim_id` predicate the recheck's `reason=`
                    // string already switches on.
                    record_deprovision_deny_split(
                        m, "yuzu_auth_saml_deprovisioned_denied_genuine_total",
                        "yuzu_auth_saml_deprovisioned_denied_store_unavailable_total",
                        decision.scim_id.has_value());
                    // Also bump the established general SAML login counter
                    // — see the primary check above.
                    m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
                }
                res.set_header("Set-Cookie", kBindCookieClear);
                res.set_redirect("/login?error=saml");
                return;
            }

            // #1828.3: the verifier flags (rather than logs or increments
            // directly — it has no metrics handle) when the assertion's
            // group-attribute values exceeded the `saml::kMaxGroupValues`
            // (200) cap. Bump the counter here, once per login, not a
            // per-value/per-login log line (anti-flood — same rationale as
            // the sibling metric-only signals in
            // docs/observability-conventions.md). Reached ONLY when the
            // fine-grained reconcile block above did NOT already deny this
            // login for the same reason (`rbac_store_` absent, or
            // `--saml-group-attribute` unconfigured) — a truncated assertion
            // under an active reconcile is denied before session mint and
            // never reaches this point.
            if (result.value().group_cap_truncated) {
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_saml_group_cap_truncated_total").increment();
                }
            }
        } catch (const std::exception& e) {
            spdlog::error("SAML ACS: internal error during validation/session: {}", e.what());
            audit_log(req, "auth.saml_login_failed", "error", {}, {}, "internal error");
            emit_event("auth.saml_login_failed", req,
                       {{"source_ip", req.remote_addr}, {"error", "internal error"}}, {},
                       Severity::kWarn);
            if (auto* m = auth_mgr_.metrics_registry()) {
                m->counter("yuzu_auth_saml_login_total", {{"result", "error"}, {"role", "none"}}).increment();
            }
            res.set_header("Set-Cookie", kBindCookieClear);
            res.set_redirect("/login?error=saml");
            return;
        }

        // Clear the binding cookie now that the round-trip is complete.
        res.set_header("Set-Cookie", kBindCookieClear);
        res.set_header("Set-Cookie", "yuzu_session=" + session_token + session_cookie_attrs());

        // Explicit-principal audit row — request lands at /saml/acs with no session
        // cookie yet, so the default resolve_session path would leave principal empty
        // (same rationale as the OIDC /auth/callback audit, Gate 4 consistency B3).
        // Re-validate the freshly-minted session (mirrors the OIDC /auth/callback
        // pattern) to capture the RESOLVED role — group-mapping may have made this
        // login an admin — rather than hard-coding "user" and hiding an admin SAML
        // login from the audit trail.
        auto saml_effective_role = auth_mgr_.validate_session(session_token, auth::SessionTouch::kSlide)
                                       .transform([](const auth::Session& s) {
                                           return auth::role_to_string(s.role);
                                       })
                                       .value_or(std::string{"user"});
        // comp-S1 / UP-5: when the login resolved to admin, name the granting
        // group in the audit detail so a reviewer can see WHY this SAML login
        // is admin without cross-referencing boot flags. Matching is exact
        // against the single configured saml_admin_gid, so there is exactly
        // one candidate group to log — no ambiguity about which of possibly
        // several assertion groups triggered the promotion.
        // ADR-2001 PR4a — mirror the OIDC audit pattern exactly (auth.oidc_
        // login above): the STABLE `saml_principal` is the audit KEY
        // (never sanitized — it is not a detail value), the raw NameID is
        // carried in `detail` via sanitize_detail_value (a control/newline
        // byte there is an audit-log injection/readability hazard, same
        // rationale as OIDC's display/email handling).
        auto saml_audit_detail =
            std::string("auth_source=saml;name_id=") + detail::sanitize_detail_value(saml_name_id);
        if (saml_effective_role == auth::role_to_string(auth::Role::admin)) {
            saml_audit_detail += ";admin_group=" + saml_admin_gid;
        }
        audit_log_for_principal(req, "auth.saml_login", "ok", saml_principal, saml_effective_role,
                                "User", saml_principal, saml_audit_detail);
        emit_event("auth.saml_login", req,
                   {{"source_ip", req.remote_addr},
                    {"username", saml_principal},
                    {"auth_method", "saml"},
                    {"name_id", detail::sanitize_detail_value(saml_name_id)}});
        if (auto* m = auth_mgr_.metrics_registry()) {
            // #1828.1: role label lets a SIEM/Grafana query distinguish admin
            // vs user SSO logins without joining against the audit store —
            // sourced from the same saml_effective_role already resolved for
            // the audit row above, never re-derived.
            m->counter("yuzu_auth_saml_login_total",
                       {{"result", "ok"}, {"role", saml_effective_role}})
                .increment();
        }

        // RelayState open-redirect safety: only accept same-origin relative paths.
        // Reject:
        //   - protocol-relative paths  ("//evil.com")
        //   - backslash-second-char    ("/\evil.com" — browsers normalize '\' → '/')
        //   - values containing '\'    (anywhere — same normalization risk)
        //   - values containing control characters (tab, newline, CR, <0x20 — header injection)
        //   - any byte ≥ 0x80 (non-ASCII — kills fullwidth/Unicode slash lookalikes
        //     such as U+FF0F FULLWIDTH SOLIDUS which browsers may canonicalize to '/')
        //   - any ".." path segment (H-D: url_decode runs before this check, so
        //     "/%2e%2e/admin" → "/../admin" → rejected here)
        auto is_safe_relay_state = [](const std::string& rs) -> bool {
            if (rs.empty() || rs[0] != '/') return false;
            if (rs.size() >= 2 && (rs[1] == '/' || rs[1] == '\\')) return false;
            for (unsigned char c : rs) {
                if (c < 0x20 || c >= 0x80 || c == '\\') return false;
            }
            // Reject any ".." path segment (prevents path traversal after url_decode).
            {
                std::size_t p = 1; // skip leading '/'
                while (p <= rs.size()) {
                    const auto slash = rs.find('/', p);
                    const auto seg_end = (slash == std::string::npos) ? rs.size() : slash;
                    if (rs.compare(p, seg_end - p, "..") == 0) return false;
                    if (slash == std::string::npos) break;
                    p = slash + 1;
                }
            }
            return true;
        };
        auto target = is_safe_relay_state(relay_state) ? relay_state : std::string{"/home"};
        res.set_redirect(target);
    });

    // ── JIT admin elevation (SOC 2 CC6.3/CC6.6) — /auth-and-authz P1 #9 ───────
    // A pre-authorized (users.elevation_eligible) operator activates a
    // time-boxed, justified, MFA-gated admin elevation on their COOKIE session;
    // effective_role() then treats the session as admin for the window and it
    // auto-reverts. See docs/auth-architecture.md "JIT admin elevation".

    // Shared step-up gate: elevating to admin and granting eligibility are both
    // high-risk and require a fresh MFA proof (reuses require_mfa_step_up).
    // window_secs lets the elevation path force a positive step-up window even
    // when the operator has globally disabled step-up (--mfa-step-up-window-secs
    // <= 0): elevation is the privilege boundary, so it ALWAYS requires a fresh
    // proof, never honouring that escape hatch (Hermes pass-1 #3).
    auto elevation_step_up = [this](const httplib::Request& req, httplib::Response& res,
                                    const auth::Session& session, const std::string& label,
                                    int window_secs) -> bool {
        const StepUpAuditFn audit = [this](const httplib::Request& r, const std::string& a,
                                           const std::string& rs, const std::string& tt,
                                           const std::string& ti, const std::string& d) {
            return audit_log(r, a, rs, tt, ti, d);
        };
        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            // Fail closed: the privilege boundary never passes because the store is unwired.
            refuse_step_up_store_unwired(req, res, session, audit, label,
                                         auth_mgr_.metrics_registry());
            return false;
        }
        const DurableProofFn durable = [this](const httplib::Request& r, const auth::Session& s) {
            return durable_mfa_proof_for(r, s);
        };
        return require_mfa_step_up(req, res, session, *db, window_secs, audit, label,
                                   cfg_.mfa_enforcement, auth_mgr_.metrics_registry(), &durable,
                                   nullptr);
    };
    // Step-up window for the elevation surfaces: the global window when it is
    // positive, else 300 s. So disabling the global gate (<= 0) does not disable
    // it here, and the privilege boundary keeps a fresh-proof check. A positive
    // window below 300 is used as-is; this substitutes, it does not floor.
    const int kElevationStepUpWindow =
        cfg_.mfa_step_up_window_secs > 0 ? cfg_.mfa_step_up_window_secs : 300;

    // POST /api/v1/users/<name>/elevation-eligibility — admin grants/revokes who
    // may elevate. Body: {"eligible": <bool>}. Admin + step-up gated.
    //
    // Registered on TWO route forms (both bound to the same handler below):
    //   - /api/v1/users/([^/]+)/elevation-eligibility  — path-segment form, for
    //     local usernames.
    //   - /api/v1/users/elevation-eligibility?username=<principal> — query form,
    //     REQUIRED for a durable SSO principal (`oidc:<iss>#<sub>`). httplib
    //     percent-decodes the path (%2F -> '/', %23 -> '#') and strips the
    //     literal '#' fragment BEFORE route-regex matching, so a `([^/]+)`
    //     path segment can never carry the '/' and '#' an SSO principal
    //     contains — that route 404s for every real IdP identity. The query
    //     form mirrors the proven `DELETE /api/v1/sessions?username=` pattern.
    auto set_elevation_eligibility = [this, elevation_step_up, kElevationStepUpWindow](
                                         const httplib::Request& req, httplib::Response& res) {
        const auto cid = detail::make_correlation_id();
        res.set_header("X-Correlation-Id", cid);
        // Inline A4 admin gate (#1748 H3): a new REST route must carry the
        // A4 envelope on its denial path, not require_admin's legacy
        // {"error":{code,message}} body. Replicates require_admin's
        // token-type guards + role check, but gates on effective_role
        // (so an active elevation passes) and audits `auth.admin_required`.
        auto session = resolve_session(req);
        if (!session) {
            res.status = 401;
            res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
            return;
        }
        if (!session->token_scope_service.empty() || !session->mcp_tier.empty()) {
            audit_log(req, "auth.admin_required", "denied", "endpoint", req.path,
                      "non-interactive token blocked from admin route");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "non-interactive tokens cannot "
                                                       "perform admin operations",
                                                  cid),
                            "application/json");
            return;
        }
        if (auth::effective_role(*session) != auth::Role::admin) {
            audit_log(req, "auth.admin_required", "denied", "endpoint", req.path);
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "admin role required", cid,
                                                  "elevate via POST /api/v1/elevate, or use "
                                                  "an admin account"),
                            "application/json");
            return;
        }
        if (!elevation_step_up(req, res, *session,
                               "POST /api/v1/users/{name}/elevation-eligibility",
                               kElevationStepUpWindow))
            return;
        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            // Defensive: the auth store is the PostgreSQL-backed AuthDB wired at boot (the server
            // refuses to start without its database), so no flag fixes a missing one; the
            // remediation is the generic retry/contact text, not a startup option.
            res.status = 503;
            res.set_content(detail::error_json_a4(503, "JIT elevation requires the "
                                                       "persistent auth store",
                                                  cid, "retry shortly or contact an administrator"),
                            "application/json");
            return;
        }
        // Path-segment form (local usernames) OR query form (SSO
        // principals — see the route-registration comment above for
        // why a path segment can't carry the '/' and '#' of an
        // `oidc:<iss>#<sub>` principal).
        const std::string target = (req.matches.size() > 1 && req.matches[1].matched)
                                        ? req.matches[1].str()
                                        : req.get_param_value("username");
        // #1852 — `target` may be a durable SSO principal
        // (`oidc:<iss>#<sub>`); an admin must be able to grant
        // elevation eligibility to an SSO operator, not just a
        // local account. `is_valid_principal` is a strict
        // superset of `is_valid_username`, so local-target
        // behaviour is unchanged.
        if (target.empty() || !is_valid_principal(target)) {
            res.status = 400;
            res.set_content(detail::error_json_a4(400, "invalid username format", cid,
                                                  "username must match the allowed format"),
                            "application/json");
            return;
        }
        // Block self-grant (review UP-6 / security-LOW): an operator —
        // including one acting under an active elevation — must not set
        // their OWN eligibility, which would let a temporary admin
        // window manufacture a durable self-elevation right. Eligibility
        // is always granted by another admin.
        if (target == session->username) {
            audit_log(req, "user.elevation_eligibility.set", "denied", "User", target,
                      "self_grant_blocked");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "cannot change your own elevation "
                                                       "eligibility",
                                                  cid, "another administrator must set it"),
                            "application/json");
            return;
        }
        auto body = nlohmann::json::parse(req.body, nullptr, false);
        if (!body.is_object() || !body.contains("eligible") ||
            !body["eligible"].is_boolean()) {
            res.status = 400;
            res.set_content(detail::error_json_a4(400, "body must be {\"eligible\": bool}",
                                                  cid),
                            "application/json");
            return;
        }
        const bool eligible = body["eligible"].get<bool>();
        // Granting eligibility is a STANDING right to elevate: an elevated session (admin only
        // through its own temporary elevation) must not extend it to another account. Revoking
        // stays open to an elevated session, since that only removes access.
        if (eligible && session->role != auth::Role::admin) {
            audit_log(req, "user.elevation_eligibility.set", "denied", "User", target,
                      "elevated_session_eligibility_grant_blocked");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "granting elevation eligibility needs your "
                                                       "own administrator role, not an elevation",
                                                  cid, "another administrator must grant it"),
                            "application/json");
            return;
        }
        if (auto r = db->set_elevation_eligible(target, eligible); !r) {
            const auto err = r.error();
            const int code = err == AuthDBError::UserNotFound ? 404 : 500;
            audit_log(req, "user.elevation_eligibility.set", "error", "User", target,
                      "store error");
            res.status = code;
            res.set_content(detail::error_json_a4(code,
                                                  code == 404 ? "user not found"
                                                              : "failed to update",
                                                  cid),
                            "application/json");
            return;
        }
        // Revoking eligibility must terminate any in-flight elevation (governance UP-1):
        // at once on this replica, and on the others at their next session-generation poll
        // (about 1 s, up to about 30 s while that read is failing or slow; neither bound holds
        // after a database restore or a failover to a lagging standby, which can bring a cleared
        // elevation back: restart every replica, see docs/ops-runbooks/auth-db-recovery.md,
        // "Sessions are durable"). Symmetric with the
        // session wipe on demote/delete, so an incident-response "revoke now" actually drops
        // the operator's admin access rather than leaving it standing for up to the window.
        int cleared = 0;
        if (!eligible) {
            auto rv = auth_mgr_.revoke_user_elevations(target);
            if (!rv) {
                // The eligibility flag persisted, but clearing the in-flight
                // elevation failed durably — the "revoke now" is NOT complete, an
                // active admin elevation may still be live. Fail CLOSED (503 +
                // error audit) rather than a false "ok" that tells an incident
                // responder the access was dropped (adversarial C2). The
                // eligibility flip is durable, so a retry re-runs only the clear.
                spdlog::error("elevation-eligibility: durable elevation clear failed for '{}': {}",
                              ::yuzu::log_key_token(target), ::yuzu::log_key_token(rv.error()));
                audit_log(req, "user.elevation_eligibility.set", "error", "User", target,
                          "eligible=false elevation_clear_failed=true detail=" + rv.error());
                res.status = 503;
                res.set_content(
                    detail::error_json_a4(503,
                                          "eligibility updated but active elevations could not be "
                                          "cleared; retry to complete the revocation",
                                          cid),
                    "application/json");
                return;
            }
            cleared = *rv;
        }
        audit_log(req, "user.elevation_eligibility.set", "ok", "User", target,
                  std::string(eligible ? "eligible=true" : "eligible=false") +
                      (cleared > 0 ? " elevations_cleared=" + std::to_string(cleared) : ""));
        res.set_content(R"({"status":"ok"})", "application/json");
    };
    // Path form: local usernames.
    sink.Post(R"(/api/v1/users/([^/]+)/elevation-eligibility)", set_elevation_eligibility);
    // Query form: required for SSO principals (`?username=oidc:<iss>#<sub>`,
    // percent-encoded). The two patterns don't collide — this fixed path has
    // exactly two segments after /api/v1/users, the path-param pattern
    // requires three.
    sink.Post(R"(/api/v1/users/elevation-eligibility)", set_elevation_eligibility);

    // POST /api/v1/elevate — activate a time-boxed admin elevation on THIS cookie
    // session. Body: {"justification": <str, required>, "duration_secs": <int>}.
    sink.Post("/api/v1/elevate", [this, elevation_step_up,
                                   kElevationStepUpWindow](const httplib::Request& req,
                                                           httplib::Response& res) {
        const auto cid = detail::make_correlation_id();
        res.set_header("X-Correlation-Id", cid);
        // Elevation is COOKIE-session only — an API/MCP token cannot elevate
        // (it carries no cookie, and elevate_session keys on the cookie token).
        auto token = extract_session_cookie(req);
        if (token.empty()) {
            res.status = 401;
            res.set_content(detail::error_json_a4(401, "elevation requires an interactive session",
                                                  cid, "sign in to the dashboard, then elevate"),
                            "application/json");
            return;
        }
        auto session = auth_mgr_.validate_session(token, auth::SessionTouch::kSlide);
        // Also 401 when this cookie is not the credential the request was authenticated with.
        if (!session || !request_pin::admits(*session)) {
            res.status = 401;
            res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
            return;
        }
        auto* db = auth_mgr_.auth_db_ptr();
        if (!db) {
            // Defensive, as above: no startup flag fixes a missing PostgreSQL-backed auth store.
            res.status = 503;
            res.set_content(detail::error_json_a4(503, "JIT elevation requires the persistent auth "
                                                       "store",
                                                  cid, "retry shortly or contact an administrator"),
                            "application/json");
            return;
        }
        // A SAML session never elevates, however its row is flagged: a SAML sign-in writes a row
        // (`provision_saml_identity`), SAML carries no second-factor proof of its own (step-up is
        // refused for it), and the refusal comes before any eligibility read so the answer never
        // hints that an administrator could grant it.
        if (session->auth_source == "saml") {
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    "SAML sessions cannot elevate");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid), "application/json");
            return;
        }
        // Eligibility (fail-closed): a store read error denies.
        auto elig = db->is_elevation_eligible(session->username);
        if (!elig || !*elig) {
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    elig ? "not eligible" : "eligibility read failed");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid,
                                                  "ask an administrator to grant you elevation "
                                                  "eligibility"),
                            "application/json");
            return;
        }
        // governance round (UP-6/UP-7/cons-N2) — source-scope the eligibility
        // grant: `is_elevation_eligible` above keyed on the raw principal
        // STRING alone, so a session whose principal happens to collide
        // with an eligible row's username (a legacy `identity_source='local'`
        // row literally named `oidc:x#y` that somehow has
        // `elevation_eligible=1`, or any future source that mints a principal
        // string another source also uses) would otherwise borrow that row's
        // grant. SAML principals always begin `saml:` (saml_principal_id), so
        // a SAML NameID alone cannot produce an `oidc:` or local name; this is
        // defence in depth, not a closed SAML attack.
        // Require the row's `identity_source` to MATCH the session's own
        // `auth_source`: a direct mapping (`local` to `local`, `oidc` to
        // `oidc`, `saml` to `saml`), never an "oidc or else local" fallback
        // (see the comparison below). Read fresh via `get_user` rather than
        // trusting anything cached on `session` (the auth store, Postgres,
        // is the source of truth for identity_source).
        auto row = db->get_user(session->username);
        if (!row) {
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    "identity-source lookup failed");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid), "application/json");
            return;
        }
        // The eligible row's `identity_source` must equal the session's own
        // `auth_source` — a DIRECT mapping (`local`↔`local`, `oidc`↔`oidc`,
        // `saml`↔`saml`), NOT "oidc-or-else-local". A SAML sign-in
        // writes a row with `identity_source=="saml"`, but a SAML session never gets past the
        // explicit refusal before the eligibility read (no SAML second factor exists). This comparison stays the
        // direct mapping for when SAML-MFA lands: a SAML session can only ever spend a row whose
        // `identity_source` is `saml`, never a `local` or `oidc` one (Hermes cyber-review
        // finding, #1852 hardening).
        //
        // An `engine_token` session (design doc §6/§9) never reaches this
        // comparison at all: `POST /api/v1/elevate` is COOKIE-session only
        // (see the `extract_session_cookie`/`validate_session` gate above —
        // an engine session is synthesized fresh per bearer request and is
        // never placed in the cookie `sessions_` map). If that structural
        // gate were ever bypassed, `db->get_user(session->username)` for an
        // `engine:<slug>` username would still fail (`!row`, no `users` row)
        // and deny at the branch above. Belt-and-braces default-deny, both
        // intended.
        const std::string& expected_identity_source = session->auth_source;
        if (row->identity_source != expected_identity_source) {
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    "identity-source mismatch");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid), "application/json");
            return;
        }
        // MFA is MANDATORY to elevate (review #JIT security-F1). Elevation is the
        // privilege-crossing boundary (non-admin → full admin), so — UNLIKE the
        // other step-up sites where the actor is already admin — a second factor
        // is required unconditionally, NOT gated on --mfa-enforcement.
        //
        // OIDC-amr follow-up (docs/security-reviews/jit-elevation-2026-06-30.md):
        // an OIDC session whose IdP login attested MFA via the `amr` claim
        // already carries a seeded `Session::mfa_verified_at` (set at
        // /auth/callback via amr_asserts_mfa). That proof satisfies "a second
        // factor" in place of local TOTP enrollment.
        //
        // LOAD-BEARING: the two identity sources are handled by DISJOINT
        // branches, not a single "skip the local check" flag. An OIDC session
        // must NEVER fall through to the local `mfa_status` lookup — a local
        // *namesake* account (same username, different identity) might be
        // TOTP-enrolled, and passing that check for an OIDC caller would grant
        // elevation on a factor the OIDC caller never actually presented
        // (security-F1 / hardening-round S-2). This seam is the ONLY place
        // that unconditionally blocks a single-factor (no-amr) OIDC session
        // from elevating — require_mfa_step_up's own no-proof-OIDC branch can
        // PASS a request through when --mfa-enforcement doesn't protect the
        // role (e.g. "optional"), so the decision must not be deferred there.
        //
        // As with the identity-source comparison above, an `engine_token`
        // session cannot reach this code (cookie-session-only route,
        // enforced structurally, plus the `!row` deny two branches up). Were
        // it ever to arrive here, `session->auth_source == "oidc"` is false
        // for "engine_token", so it takes the local-session `else` branch
        // below, which requires local TOTP enrollment the
        // engine principal's non-existent `users` row can never satisfy —
        // denied either way.
        const bool oidc_amr_proof = session->auth_source == "oidc" &&
                                    session->mfa_verified_at.time_since_epoch().count() != 0;
        const bool oidc_amr_elevation = cfg_.jit_oidc_amr_elevation && oidc_amr_proof;
        if (session->auth_source == "oidc") {
            // An OIDC session's ONLY acceptable second factor is a seeded amr
            // proof (IdP-attested MFA) with the toggle on. There is no way for
            // an OIDC session to present a local TOTP step-up (its step-up is
            // re-SSO, not a TOTP code), so toggle-off means OIDC sessions
            // cannot elevate at all, not "fall back to local TOTP".
            if (!oidc_amr_elevation) {
                const char* reason =
                    cfg_.jit_oidc_amr_elevation
                        ? "no MFA in SSO login (the IdP did not assert amr MFA) — "
                          "re-authenticate via your IdP with MFA"
                        : "OIDC-amr elevation is disabled (--no-jit-oidc-amr-elevation); "
                          "elevate from a local session with TOTP";
                audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                        auth::role_to_string(session->role), "User", session->username,
                                        reason);
                res.status = 403;
                res.set_content(detail::error_json_a4(403, "elevation requires a second factor", cid,
                                                      reason),
                                "application/json");
                return;
            }
            // Fall through to elevation_step_up below (freshness check on the
            // amr-seeded proof).
        } else {
            // Local session: mandatory local TOTP enrollment (unchanged). An
            // eligible operator with no TOTP enrolled is refused here
            // (require_mfa_step_up would otherwise pass them through under the
            // default optional mode). ★ SECURITY (architect BLOCK): a
            // store/decrypt failure (SecretUnavailable/QueryFailed) is
            // ALREADY a deny here (elevation is refused either way, never
            // granted on error) — but it must be a distinct fail-closed 503,
            // not conflated with the genuine "not enrolled, go enroll" 403,
            // so an operator/SIEM can tell "MFA store is down" from
            // "this account has no MFA".
            auto st = db->mfa_status(session->username);
            if (!st && is_store_unavailable(st.error())) {
                audit_log_for_principal(req, "role.elevation.denied", "error", session->username,
                                        auth::role_to_string(session->role), "User", session->username,
                                        "mfa_status: secret/store unavailable (fail-closed)");
                res.status = 503;
                res.set_content(detail::error_json_a4(503, "authentication store is temporarily "
                                                           "unavailable",
                                                      cid),
                                "application/json");
                if (auto* m = auth_mgr_.metrics_registry()) {
                    m->counter("yuzu_auth_secret_unavailable_total", {{"route", "elevate"}})
                        .increment();
                }
                return;
            }
            if (!st || !st->enrolled) {
                audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                        auth::role_to_string(session->role), "User", session->username,
                                        "no MFA enrolled (a second factor is required to elevate)");
                res.status = 403;
                res.set_content(detail::error_json_a4(403, "elevation requires an enrolled second factor",
                                                      cid, "enroll MFA (Settings -> Security and "
                                                           "sign-in -> Two-factor sign-in) before you "
                                                           "can elevate"),
                                "application/json");
                return;
            }
        }
        // High-risk: require a fresh MFA proof (step-up) before granting admin.
        // kElevationStepUpWindow (the global window when positive, else 300 s) so
        // a globally-disabled gate can't skip the proof for the privilege boundary.
        if (!elevation_step_up(req, res, *session, "POST /api/v1/elevate",
                               kElevationStepUpWindow)) {
            // The shared gate set the 401 challenge + audited mfa.step_up; add the
            // elevation-specific denial so the role.elevation.* trail is complete
            // (Hermes pass-1 #4).
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    "mfa_step_up_refused");
            return;
        }
        auto body = nlohmann::json::parse(req.body, nullptr, false);
        // Type-guard the fields: a present-but-wrong-type value would otherwise
        // throw nlohmann type_error.302 → httplib 500 (review UP-2/cpp-safety).
        if (body.is_object() &&
            ((body.contains("justification") && !body["justification"].is_string()) ||
             (body.contains("duration_secs") && !body["duration_secs"].is_number_integer()))) {
            res.status = 400;
            res.set_content(detail::error_json_a4(400, "justification must be a string and "
                                                       "duration_secs an integer",
                                                  cid),
                            "application/json");
            return;
        }
        std::string justification =
            body.is_object() ? body.value("justification", std::string{}) : std::string{};
        // Justification is mandatory (the auditable reason). Sanitise control
        // bytes incl. DEL (anti log-injection) and cap length (anti audit-row
        // bloat).
        for (char& c : justification)
            if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) == 0x7F)
                c = ' ';
        // trim surrounding whitespace for the empty-check
        auto first = justification.find_first_not_of(' ');
        if (first == std::string::npos) {
            res.status = 400;
            res.set_content(detail::error_json_a4(400, "justification is required", cid,
                                                  "include a non-empty \"justification\""),
                            "application/json");
            return;
        }
        if (justification.size() > kMaxJustificationLength) {
            justification.resize(kMaxJustificationLength);
            // Back up to a UTF-8 code-point boundary so the audit detail never
            // ends mid-sequence (#1748 L2). Walk back over continuation bytes
            // (0x80-0xBF) to the lead byte; if the lead byte's declared length
            // overruns the truncated end, drop that partial code point.
            std::size_t i = justification.size();
            while (i > 0 && (static_cast<unsigned char>(justification[i - 1]) & 0xC0) == 0x80)
                --i;
            if (i > 0) {
                const unsigned char lead = static_cast<unsigned char>(justification[i - 1]);
                const std::size_t seq_len =
                    lead < 0x80 ? 1 : lead < 0xE0 ? 2 : lead < 0xF0 ? 3 : 4;
                if (justification.size() - (i - 1) < seq_len)
                    justification.resize(i - 1);
            }
        }
        // Read as int64 first: a JSON integer > INT_MAX passes is_number_integer()
        // but get<int>() would THROW (→ 500). Range-check in 64-bit, then narrow
        // (Hermes pass-1 #1).
        std::int64_t raw_duration = body.is_object() ? body.value("duration_secs", std::int64_t{0})
                                                     : std::int64_t{0};
        // An explicit NEGATIVE duration is a client error, not "give me the max"
        // (review UP-5 least-privilege). Absent or 0 defaults to the cap.
        if (raw_duration < 0) {
            res.status = 400;
            res.set_content(detail::error_json_a4(400, "duration_secs must be positive", cid),
                            "application/json");
            return;
        }
        int duration = (raw_duration == 0 || raw_duration > cfg_.jit_max_elevation_secs)
                           ? cfg_.jit_max_elevation_secs // unspecified → cap; over-cap → clamp
                           : static_cast<int>(raw_duration);
        // TOCTOU re-check (Hermes pass-1 #2 / unhappy-path UP-1): eligibility was
        // read before the human-time MFA step-up. Re-verify it immediately before
        // granting so an admin who revoked eligibility mid-step-up wins the race.
        if (auto re = db->is_elevation_eligible(session->username); !re || !*re) {
            audit_log_for_principal(req, "role.elevation.denied", "denied", session->username,
                                    auth::role_to_string(session->role), "User", session->username,
                                    "eligibility revoked during step-up");
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid), "application/json");
            return;
        }
        auto until = auth_mgr_.elevate_session(token, std::chrono::seconds(duration));
        if (!until) {
            res.status = 401; // session vanished between validate and elevate
            res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
            return;
        }
        // Re-read eligibility AFTER the elevation has committed, fail CLOSED. The eligibility revoke flips the flag BEFORE it clears the user's durable
        // elevations, so either this re-read sees the flipped flag (and this branch rolls the
        // elevation back), or the flip comes after this re-read, which means the revoke's clear
        // runs after the elevation committed and ends it. The check before elevate_session
        // alone leaves a window in which the clear matches no row and the elevation then
        // commits. No `role.elevation.granted` row is written in any of the three outcomes (403,
        // 503, 500). In the first two the elevation was rolled back; in the third (the
        // compensating revoke failed) it may still be live.
        if (auto post = db->is_elevation_eligible(session->username); !post || !*post) {
            auto undo = auth_mgr_.revoke_elevation(token); // same compensation as the audit arm
            if (!undo) {
                // The compensating revoke itself failed durably: the elevation is LIVE for an
                // account that is no longer eligible (or whose eligibility is unreadable).
                spdlog::critical("elevation for '{}' committed but eligibility {} AND the "
                                 "compensating revoke FAILED ({}) - elevation is LIVE; manual "
                                 "revocation required",
                                 ::yuzu::log_key_token(session->username),
                                 post ? "was revoked" : "could not be re-read", undo.error());
                audit_log_for_principal(req, "role.elevation.denied", "error", session->username,
                                        auth::role_to_string(session->role), "User",
                                        session->username,
                                        "eligibility recheck after grant failed; "
                                        "rollback_failed=true");
                res.status = 500;
                res.set_content(
                    detail::error_json_a4(
                        500, "elevation could not be rolled back; it may be active", cid,
                        "end it with POST /api/v1/elevate/revoke from this session, or have an "
                        "administrator send POST /api/v1/users/{name}/elevation-eligibility with "
                        "{\"eligible\": false}; then check the auth + session stores"),
                    "application/json");
                return;
            }
            audit_log_for_principal(req, "role.elevation.denied", post ? "denied" : "error",
                                    session->username, auth::role_to_string(session->role), "User",
                                    session->username,
                                    post ? "eligibility revoked during elevation"
                                         : "eligibility read failed after elevation");
            if (!post) {
                res.status = 503;
                res.set_content(detail::error_json_a4(503, "eligibility could not be confirmed "
                                                           "after the elevation; the elevation "
                                                           "was rolled back",
                                                      cid, "retry shortly or contact an "
                                                           "administrator"),
                                "application/json");
                return;
            }
            res.status = 403;
            res.set_content(detail::error_json_a4(403, "not authorized to elevate", cid,
                                                  "ask an administrator to grant you elevation "
                                                  "eligibility"),
                            "application/json");
            return;
        }
        // `until` may be CLAMPED to the session's own absolute expiry
        // (follow-up B, security review 2026-06-30) — report the TRUE
        // remaining time, not the requested/capped `duration`. A live window
        // is CEIL'd (never floor/truncated) — duration_cast truncates toward
        // zero, so a genuinely-live sub-second remainder (e.g. duration_secs:1
        // re-sampled a moment later) would falsely report 0 across all three
        // channels (HIGH, adversarial review). Only a non-live/edge window
        // (until <= now) floors to 0.
        const auto elevate_now = std::chrono::system_clock::now();
        auto remaining = (*until > elevate_now)
                              ? std::chrono::ceil<std::chrono::seconds>(*until - elevate_now)
                              : std::chrono::seconds(0);
        // `*until` is an absolute wall-clock instant since HA WS-1/1a (durable
        // session, ADR-2002 §4), so it reports directly — no steady→system
        // projection needed. iso8601_utc formats the true (post-clamp) expiry.
        const std::string expires_at_str = iso8601_utc(*until);
        // FAIL-CLOSED on the mandatory grant audit (review UP-3): a privileged
        // activation must never stand without a durable record. If the audit row
        // can't persist, ROLL BACK the elevation (compensating revoke, mirrors
        // the break-glass arm) and 500 with Sec-Audit-Failed — rather than leave
        // a silent admin window.
        // Stamp the factor source (oidc_amr vs local_totp, PR #1799) so access
        // reviews can tell an IdP-MFA'd elevation apart from a locally-enrolled
        // one, and carry the TRUE post-clamp window + absolute expires_at (PR
        // #1792). duration_secs is remaining.count() — the post-clamp value the
        // analytics event and JSON response also use — NOT the requested/capped
        // `duration`, so all three channels agree even when the window was
        // clamped to the session's own absolute expiry (evidence integrity,
        // docs/auth-architecture.md:238-240).
        //
        // Field ordering is load-bearing: BOTH machine-parsed tokens (`mfa=` and
        // `expires_at=`) precede the operator free-text `justification=` (only
        // control-bytes sanitised), so a crafted justification (e.g.
        // "x mfa=local_totp") cannot forge either token that access reviews and
        // tests grep for (hardening-round consistency S-3).
        const char* mfa_factor_label = oidc_amr_elevation ? "oidc_amr" : "local_totp";
        if (!audit_log_for_principal(req, "role.elevation.granted", "ok", session->username, "admin",
                                     "User", session->username,
                                     "duration_secs=" + std::to_string(remaining.count()) +
                                         " mfa=" + mfa_factor_label +
                                         " expires_at=" + expires_at_str +
                                         " justification=" + justification)) {
            auto rollback = auth_mgr_.revoke_elevation(token); // un-elevate — no record, no grant
            if (!rollback) {
                // The compensating revoke itself failed durably: the elevation is
                // LIVE AND UNRECORDED — the worst state. Do not claim "not
                // granted"; escalate loudly (CRITICAL) so an operator manually
                // revokes, and still fail the request (adversarial C2).
                spdlog::critical("role.elevation.granted audit FAILED for '{}' AND the compensating "
                                 "revoke ALSO FAILED ({}) — elevation is LIVE and UNRECORDED; "
                                 "manual revocation required",
                                 ::yuzu::log_key_token(session->username), rollback.error());
                res.status = 500;
                res.set_header("Sec-Audit-Failed", "true");
                res.set_content(
                    detail::error_json_a4(500,
                                          "elevation could neither be recorded nor rolled back; it "
                                          "may be active — revoke it manually and check the stores",
                                          cid, "revoke manually; check the audit + session stores"),
                    "application/json");
                return;
            }
            spdlog::error("role.elevation.granted audit FAILED for '{}' — elevation rolled back",
                          ::yuzu::log_key_token(session->username));
            res.status = 500;
            res.set_header("Sec-Audit-Failed", "true");
            res.set_content(detail::error_json_a4(500, "could not record the elevation; not granted",
                                                  cid, "retry; if it persists, check the audit store"),
                            "application/json");
            return;
        }
        // duration_secs here is remaining.count() (the true post-clamp value),
        // not the requested/capped `duration` — matches the audit row and the
        // JSON response so all three channels agree (governance hardening
        // round, consistency). With the ceil above, a live window is always
        // >= 1 (never truncated to 0); only the dead-window edge case is 0.
        // expires_at is carried too (L2, adversarial review) so this channel
        // matches the audit row and the JSON response (docs/auth-architecture.md:238-240).
        emit_event("role.elevation.granted", req,
                   {{"username", session->username},
                    {"duration_secs", std::to_string(remaining.count())},
                    {"expires_at", expires_at_str}},
                   {}, Severity::kWarn);
        nlohmann::json out = {
            {"status", "ok"}, {"expires_in", remaining.count()}, {"expires_at", expires_at_str}};
        res.set_content(out.dump(), "application/json");
    });

    // POST /api/v1/elevate/revoke — manual step-down (clear an active elevation).
    sink.Post("/api/v1/elevate/revoke",
              [this](const httplib::Request& req, httplib::Response& res) {
                  res.set_header("X-Correlation-Id", detail::make_correlation_id());
                  auto token = extract_session_cookie(req);
                  if (token.empty()) {
                      res.status = 401;
                      res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
                      return;
                  }
                  auto session = auth_mgr_.validate_session(token, auth::SessionTouch::kSlide);
                  if (!session || !request_pin::admits(*session)) {
                      res.status = 401;
                      res.set_content(detail::a4_denial(res, 401, "unauthorized"), "application/json");
                      return;
                  }
                  bool lookup_degraded = false;
                  auto rev = auth_mgr_.revoke_elevation(token, &lookup_degraded);
                  if (!rev) {
                      // Durable clear failed — the elevation may still be LIVE.
                      // Fail CLOSED (503 + error audit) rather than auditing a
                      // false `role.elevation.revoked ok` (adversarial C2).
                      spdlog::error("elevate/revoke: durable clear failed for '{}': {}",
                                    ::yuzu::log_key_token(session->username), rev.error());
                      audit_log_for_principal(req, "role.elevation.revoked", "error",
                                              session->username,
                                              auth::role_to_string(session->role), "User",
                                              session->username,
                                              "durable_clear_failed=true detail=" + rev.error());
                      res.status = 503;
                      res.set_content(
                          detail::a4_denial(res, 503, "could not revoke the elevation; retry"),
                          "application/json");
                      return;
                  }
                  const bool was_elevated = *rev;
                  // A degraded pre-clear lookup means the clear succeeded but whether the
                  // session WAS elevated is unknown (`*rev` is then only "a row existed"):
                  // never claim an elevation was ended.
                  audit_log_for_principal(req, "role.elevation.revoked", "ok", session->username,
                                          auth::role_to_string(session->role), "User",
                                          session->username,
                                          lookup_degraded ? "was_elevated=unknown"
                                          : was_elevated  ? "was_elevated=true"
                                                          : "was_elevated=false");
                  res.set_content(R"({"status":"ok"})", "application/json");
              });
}

} // namespace yuzu::server
