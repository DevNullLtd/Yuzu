/// @file guardian_routes.cpp
/// Guardian dashboard HTMX routes + fragment renderers. See guardian_routes.hpp
/// for the coordination/mock contract.

#include "guardian_routes.hpp"
#include "mcp_policy.hpp" // mcp::approval_gated_hint (render probes write no denial row)

#include "guardian_rule_body_shape.hpp" // the ONE rule type table and value sets (SG-5)
#include "guardian_rule_error.hpp"      // guardian_rule_error_is_store_fault: shared with REST and MCP
#include "mcp_retry.hpp"                // mcp::kMcpStoreFaultRetryMs

#include "guaranteed_state_store.hpp"
#include "guardian_runbook_pointer.hpp"
#include "baseline_store.hpp"
#include "http_route_sink.hpp"
#include "guardian_baseline_model.hpp" // shared drift rule + list summary
#include "guardian_baseline_lifecycle_metric.hpp" // the lifecycle counter hook
#include "guardian_baseline_ops.hpp"   // the Baseline write sequences shared with the twins
#include "guardian_baseline_store_map.hpp"
#include "guardian_form_render.hpp"
#include "guardian_model.hpp" // #4037 — shared per-guard census builder
                              // (guardian_rule_agent_status_rows), so this
                              // fragment computes the SAME census as the REST
                              // /rules/{rule_id}/status and MCP
                              // get_guardian_rule_status twins
#include "guardian_push_builder.hpp"  // guardian_guard_supported_on_platform / platform_display_name / os_target_matches
#include "guardian_rule_spec.hpp"
#include "mcp_jsonrpc.hpp" // mcp::json_exceeds_depth / kMcpMaxJsonDepth: shared #2437 depth guard
#include "rest_admin_session_denials.hpp" // is_mcp_tier_session / mcp_token_denial_audit_detail
#include "rest_audit.hpp" // detail::emit_behavioral_audit — audit-before-mutate, fail closed (ADR-0033 §9)
#include "rest_a4_envelope_http.hpp" // detail::a4_denial — mints/reuses X-Correlation-Id so
                                     // header and body always agree
#include "secure_random.hpp"
#include "store_errors.hpp"
#include "web_utils.hpp"

#include <yuzu/metrics.hpp>

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <charconv>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <exception>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

// Guardian page HTML (defined in guardian_ui.cpp).
extern const char* const kGuardianHtml;
// Shared full-page detail shell (defined in guardian_page_ui.cpp); {{TITLE}} +
// {{FRAGMENT}} are substituted per request by the page-route handlers below.
extern const char* const kGuardianDetailPageHtml;

namespace yuzu::server {

namespace {

// ── Display helpers ─────────────────────────────────────────────────────────

// Slugify a Guard name into the rule_id prefix: lowercase, keep [a-z0-9._-],
// collapse other runs to a single '-', trim; falls back to "guard".
std::string slugify(const std::string& name) {
    std::string s;
    bool dash = false;
    for (unsigned char c : name) {
        char lc = static_cast<char>(std::tolower(c));
        const bool ok = (lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9') || lc == '.' ||
                        lc == '_' || lc == '-';
        if (ok) {
            s.push_back(lc);
            dash = false;
        } else if (!dash && !s.empty()) {
            s.push_back('-');
            dash = true;
        }
    }
    if (s.size() > 48) s.resize(48);
    while (!s.empty() && s.back() == '-') s.pop_back();
    return s.empty() ? "guard" : s;
}

// Short unique suffix for a generated rule_id. CSPRNG hex; epoch fallback if the
// PRNG is unavailable (id uniqueness is a UNIQUE-constraint concern, not security).
std::string short_id() {
    if (auto h = random_hex(4); h) return *h;
    return std::to_string(now_epoch_seconds());
}

// Worst-of severity ranking for a fleet/rollup badge (contract decision 5):
// remediation_failed/errored (red) > drifted (amber) > compliant (green).
// exempt is out of the denominator; stale is surfaced distinctly elsewhere.
// `uncertain` (the projected verdict cannot be proven to be the latest, or a retained event is not
// yet reflected): a clean headline is never shown over an uncertain or pending pair (#5690).
const char* worst_badge_class(int drifted, int remediation_failed, int errored, int uncertain = 0) {
    if (remediation_failed > 0 || errored > 0) return "worst-bad";
    if (drifted > 0 || uncertain > 0)
        return "worst-warn";
    return "worst-good";
}

const char* worst_badge_label(int drifted, int remediation_failed, int errored, int uncertain = 0) {
    if (remediation_failed > 0 || errored > 0) return "Action required";
    if (drifted > 0) return "Drift present";
    if (uncertain > 0)
        return "Compliant, ordering uncertain";
    return "All compliant";
}

// ── Honest-state helpers ─────────────────────────────────────────────────────
// Every Guardian panel renders only what the store returned. A missing or
// closed store, a degraded read and a genuinely empty result are three
// different states and each gets its own text: on an enforcement console,
// inventing compliance numbers (or showing a degraded read as "nothing here")
// is an observability-integrity hazard.
std::string empty_state(const std::string& title, const std::string& hint) {
    return "<div class=\"empty-state\"><b>" + title + "</b>" + hint + "</div>";
}

// Normalise an event_type ("drift.detected") to a CSS-safe suffix
// ("drift_detected") for the .et-* chip classes; unknown types render generic.
std::string event_type_class(const std::string& type) {
    std::string s = type;
    for (auto& c : s)
        if (c == '.') c = '_';
    static const std::array<const char*, 6> known{
        {"drift_detected", "drift_remediated", "remediation_failed", "guard_armed",
         "guard_unhealthy", "resilience_escalated"}};
    for (const auto* k : known)
        if (s == k) return "et-" + s;
    return "et-generic";
}

// "value_name" / "expected-hash" → "Value name" / "Expected hash" (generic
// fallback label for an assertion param not given an explicit label below).
std::string humanize_key(const std::string& key) {
    std::string s = key;
    for (auto& c : s)
        if (c == '_' || c == '-') c = ' ';
    if (!s.empty()) s[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(s[0])));
    return s;
}

// Render the assertion's specific values (what the guard checks) as <div class=kv>
// rows: a label + value, with the expected value highlighted in `hi`. Registry +
// file params get friendly labels (Key combines hive\\key, Name = value_name,
// Type = value_type); anything else is humanised. Empty if no params.
std::string render_assertion_values(const nlohmann::json& asrt, const std::string& hi) {
    if (!asrt.is_object())
        return {};
    const auto& p = asrt.value("params", nlohmann::json::object());
    if (!p.is_object() || p.empty())
        return {};
    auto as_str = [](const nlohmann::json& v) {
        return v.is_string() ? v.get<std::string>() : v.dump();
    };
    auto row = [&](const std::string& label, const std::string& val, bool highlight) {
        return "<div class=\"k\">" + html_escape(label) + "</div><div" +
               (highlight ? (" style=\"color:" + hi + ";font-weight:600\"") : std::string{}) + ">" +
               html_escape(val) + "</div>";
    };
    std::string out;
    std::unordered_set<std::string> shown;
    if (p.contains("key")) {  // registry: combine hive\\key into one "Key"
        std::string key = p.contains("hive") ? as_str(p["hive"]) + "\\" : "";
        key += as_str(p["key"]);
        out += row("Key", key, false);
        shown.insert("hive");
        shown.insert("key");
    } else if (p.contains("hive")) {
        out += row("Hive", as_str(p["hive"]), false);
        shown.insert("hive");
    }
    if (p.contains("value_name")) { out += row("Name", as_str(p["value_name"]), false); shown.insert("value_name"); }
    if (p.contains("value_type")) { out += row("Type", as_str(p["value_type"]), false); shown.insert("value_type"); }
    if (p.contains("path")) { out += row("Path", as_str(p["path"]), false); shown.insert("path"); }
    if (p.contains("expected")) { out += row("Expected value", as_str(p["expected"]), true); shown.insert("expected"); }
    if (p.contains("expected_hash")) { out += row("Expected hash", as_str(p["expected_hash"]), true); shown.insert("expected_hash"); }
    for (auto it = p.begin(); it != p.end(); ++it) {
        if (shown.count(it.key())) continue;
        out += row(humanize_key(it.key()), as_str(it.value()), it.key().rfind("expected", 0) == 0);
    }
    return out;
}

// Distinct colour for the "not yet implemented" class (an (agent, rule) pair whose
// GUARD TYPE the agent-side Guardian can't arm on that agent's platform — see
// guardian::guardian_guard_supported_on_platform for the per-type matrix; it is NOT a
// blanket macOS/Linux exclusion, e.g. Service arms on Linux today). Deliberately NOT
// green/grey so it can never read as compliant or as a stale-offline "unknown" — used
// by the fleet census, the By-Guard/By-Baseline "N not impl" tags, and the per-device
// drill-down.
constexpr const char* kNotImplColor = "var(--c5)";  // violet

// agent_id -> raw platform token ("windows"|"linux"|"darwin"|...) for currently-
// connected agents, parsed from the registry JSON (registry_.to_json()). Used both to
// fold liveness (a status row whose agent_id is absent is "unknown" — offline, can't
// verify) and, together with a rule's guard type, to flag pairs the agent-side
// Guardian does not arm yet (guardian::guardian_guard_supported_on_platform — NOT a
// blanket per-platform rule; see the #4252 matrix), so they are reported "not yet
// implemented" rather than silently looking compliant/unknown. Callers derive the
// online-id set from its keys.
std::unordered_map<std::string, std::string> parse_online_agent_os(const std::string& agents_json) {
    std::unordered_map<std::string, std::string> m;
    auto j = nlohmann::json::parse(agents_json, nullptr, false);
    const nlohmann::json* arr =
        j.is_array() ? &j
        : (j.is_object() && j.contains("agents") && j["agents"].is_array()) ? &j["agents"] : nullptr;
    if (arr)
        for (const auto& a : *arr)
            if (a.contains("agent_id") && a["agent_id"].is_string())
                m[a["agent_id"].get<std::string>()] = a.value("os", std::string{});
    return m;
}

// Per-rule current compliance rollup. THE single source for "state now", "needs
// attention", the fleet census, and the drill-downs — all derived from the pruning-
// immune status table (not the prunable event log), with the same liveness fold
// (offline agent → unknown). Keyed by rule_id; absent rule = no device has reported.
struct StateRollup {
    int64_t ok = 0, drift = 0, err = 0, unk = 0;
    // (agent, rule) pairs the rule targets on a platform the agent-side Guardian
    // does not arm THIS GUARD TYPE on (e.g. Registry/File on macOS+Linux; Service
    // on macOS only — guardian::guardian_guard_supported_on_platform is the single
    // source of the matrix). Tracked separately so it is never folded into
    // compliant or into the offline "unknown" bucket — an unenforceable pair
    // must never read as protected. Only counted when the pair has NO real
    // status row (see has_real_status below) — #4252: a pair the agent-side
    // Guardian DOES now arm (Linux Service) must not be counted here just
    // because it is also absent from some OTHER, stricter bucket.
    int64_t notimpl = 0;
    // Reported (agent, rule) pairs whose row is order-uncertain or whose retained event is not
    // yet reflected (#5690). Not a bucket: the pair is ALSO counted in ok/drift/err/unk above, so
    // it is excluded from total(); every surface that draws a compliance figure from this
    // rollup shows it beside the figure, never a clean headline over it.
    int64_t uncertain = 0;
    // Offline agents whose last reported state is errored (#7553). Not a bucket: those pairs are
    // already in unk.
    int64_t off_err = 0;
    int64_t total() const { return ok + drift + err + unk + notimpl; }
};
std::unordered_map<std::string, StateRollup>
rollup_by_rule(const std::vector<yuzu::server::GuardianAgentRuleStatus>& rows,
               const std::unordered_set<std::string>& online) {
    std::unordered_map<std::string, StateRollup> m;
    for (const auto& s : rows) {
        StateRollup& c = m[s.rule_id];
        const std::string st = online.count(s.agent_id) ? s.state : std::string("unknown");
        if (st == "compliant") ++c.ok;
        else if (st == "drifted") ++c.drift;
        else if (st == "errored") ++c.err;
        else ++c.unk;
        if (s.state == "errored" && !online.count(s.agent_id))
            ++c.off_err;
        if (s.order_uncertain || s.projection_pending)
            ++c.uncertain;
    }
    return m;
}

// Wording shared by every surface that shows the uncertain count beside a compliance figure.
std::string uncertain_phrase(int64_t n) {
    return std::to_string(n) + (n == 1 ? " pair" : " pairs") +
           " with uncertain ordering or an unreflected verdict";
}

// ── #4252 shared machinery: guard-type-aware "not implemented" + double-count
//    exclusion, used by all 3 synthetic-notimpl fold sites in this file ──────

// Composite key for one (agent, rule) pair. A real struct + hash functor, NOT a
// delimiter-joined string — and its correctness never leans on either field's
// charset, which is why it stays correct even though only one of the two now
// carries a guarantee: agent_id is client-supplied at Register (length-checked
// only, agent_service_impl.cpp), still charset-unrestricted; rule_id created
// via REST/MCP now IS charset-restricted (is_valid_rule_id, #4665), but a
// rule_id predating that check, or one reaching this struct via any other,
// non-charset-checked path, is not guaranteed charset-safe either — a
// delimiter would still be ambiguous for either field. Governance Gate 2/3/6
// independently confirmed a crafted "\x1f"-containing agent_id or rule_id
// collided the prior delimited-string key
// (`agentA\x1fextra` + `ruleX` == `agentA` + `extra\x1fruleX`), silently
// dropping a real status row from every fold. A struct key has no delimiter to
// collide on, for any byte content, by construction — this is the fix, not a
// stricter escape. Owned std::string fields (not string_view): status_pair_index
// is consumed by the baseline fold AFTER the scope where its backing status rows
// were fetched closes (see render_baseline_page_fragment), so a view-based key
// would dangle there. Precedent: stream_budget.hpp's Key/KeyHash.
struct PairStatusKey {
    std::string agent_id;
    std::string rule_id;

    bool operator==(const PairStatusKey& o) const noexcept {
        return agent_id == o.agent_id && rule_id == o.rule_id;
    }
};
struct PairStatusKeyHash {
    std::size_t operator()(const PairStatusKey& k) const noexcept {
        return std::hash<std::string>{}(k.agent_id) ^
               (std::hash<std::string>{}(k.rule_id) * 0x9e3779b97f4a7c15ULL);
    }
};

// (agent_id, rule_id) pairs that already own a REAL status row — built once
// per fragment render from the SAME status vector `rollup_by_rule()` (or, for
// the single-rule guard page, `guardian_rule_agent_status_rows()`) already
// consumes, never a second store query.
std::unordered_set<PairStatusKey, PairStatusKeyHash>
status_pair_index(const std::vector<yuzu::server::GuardianAgentRuleStatus>& rows) {
    std::unordered_set<PairStatusKey, PairStatusKeyHash> s;
    s.reserve(rows.size());
    for (const auto& r : rows) s.insert(PairStatusKey{r.agent_id, r.rule_id});
    return s;
}

// True iff `pairs` (built by a caller via status_pair_index, or the single-
// rule equivalent) already contains a real status row for (agent_id,
// rule_id). THE one exclusion predicate shared by every synthetic "not
// implemented" fold in this file: a pair that already reports real state
// must NEVER also get a synthetic notimpl increment — that additive
// double-count (present pre-#4252 for Linux Service, once Service became
// guard-type-aware-supported on Linux) is exactly the bug this predicate
// closes. Not folding this into guardian_guard_supported_on_platform itself:
// that function answers a pure "can this platform arm this guard type"
// question with no store/status dependency, and stays unit-testable as such.
bool has_real_status(const std::unordered_set<PairStatusKey, PairStatusKeyHash>& pairs,
                     std::string_view agent_id, std::string_view rule_id) {
    return pairs.contains(PairStatusKey{std::string(agent_id), std::string(rule_id)});
}

// Extract a rule's spark.type token from its canonical spec_json — the input
// to guardian::guardian_guard_supported_on_platform's guard-type-aware check.
// Parse once per rule (outside the per-agent loop at each call site), mirroring
// how build_agent_push / render_guard_page_fragment already parse spec_json
// per-render. Malformed/absent spec_json, a non-object "spark" block, or a
// non-string "type" all yield an empty token, never throw — an empty token
// reads as "unknown type" to guardian_guard_supported_on_platform, which falls
// back to the pre-#4252 Windows-only rule, so a bad row can never regress
// Registry/File support.
std::string spark_type_of(const std::string& spec_json) {
    if (spec_json.empty())
        return {};
    auto j = nlohmann::json::parse(spec_json, nullptr, /*allow_exceptions=*/false);
    if (!j.is_object() || !j.contains("spark") || !j["spark"].is_object())
        return {};
    const auto& spark = j["spark"];
    return spark.contains("type") && spark["type"].is_string() ? spark["type"].get<std::string>()
                                                               : std::string{};
}

// ── Detectability (#4252): server support-matrix stale vs. agent-observed
//    reality ────────────────────────────────────────────────────────────────
// Fires when a call site below would have counted an (agent, rule) pair as
// "not implemented" per guardian_guard_supported_on_platform's hardcoded
// matrix, but has_real_status says the agent already reports REAL status for
// that exact pair — i.e. the matrix disagrees with what the agent has
// actually observed. This is the double-count #4252 fixes; firing it here
// pins the fix and gives a live signal if the matrix ever drifts stale again
// (e.g. a future guard type ships agent-side support before this file's
// matrix is updated to match). Render-time only — it fires when an operator
// loads a Guardian fragment, NOT a continuous background monitor; naming and
// docs below say so explicitly, per the plan's detectability note. Mirrors
// app_perf_daily_store.cpp's note_read_degrade() shape (atomic relaxed
// counter + modulo-sampled log + a real bounded-label Prometheus counter,
// docs/observability-conventions.md's pre-seed rule) — deliberately NOT the
// engine_principal_store.cpp/LogCapture pattern an earlier draft of this fix
// cited, which does not exist anywhere in this tree.
// #4252 consolidated round: kMatrixStaleSparkTypes used to be its own separate
// std::array here — a THIRD independent enumeration of Guardian spark types
// alongside the schema catalog and the platform matrix, with no cross-check
// binding them (governance Gate 4 consistency-auditor finding). Now an alias
// for guardian::kKnownGuardSparkTypes (guardian_push_builder.hpp) — no third
// copy. That header's own comment states precisely what IS and is NOT bound
// by the schema-registry cross-check test: this array, not
// guardian_guard_supported_on_platform's literal if-chain.
constexpr auto& kMatrixStaleSparkTypes = guardian::kKnownGuardSparkTypes;
constexpr const char* kMatrixStaleSparkTypeUnknown = "unknown";
constexpr std::uint64_t kMatrixStaleLogSample = 50;

std::atomic<std::uint64_t> g_matrix_stale_count{0};

void note_platform_matrix_stale(yuzu::MetricsRegistry* metrics, std::string_view agent_id,
                                std::string_view rule_id, std::string_view spark_type) {
    // The metric label is the CLOSED set advertised in docs/user-manual/metrics.md — never
    // the raw authored token. spark.type is operator-authored free text. derive_rule_spec
    // (guardian_rule_spec.cpp) now refuses a type the server does not publish on create and
    // update, but a rule stored before that check (or written past it) can still carry one, so
    // passing it through verbatim would let a stored typo/garbage value
    // mint an unbounded, never-evicted Prometheus series per distinct value, which is
    // exactly what docs/observability-conventions.md's closed/bounded/pre-seeded-label rule
    // exists to prevent (precedent: dispatch_confined_arms.hpp's kQuarantineGateOutcomes
    // drives both the pre-seed and the emit side from one closed constant). The raw token
    // still reaches the sampled log line below for forensics.
    const bool known = std::ranges::find(kMatrixStaleSparkTypes, spark_type) !=
                       kMatrixStaleSparkTypes.end();
    const std::string label = known ? std::string(spark_type) : std::string(kMatrixStaleSparkTypeUnknown);
    if (metrics)
        metrics
            ->counter("yuzu_server_guardian_platform_matrix_stale_total", {{"spark_type", label}})
            .increment();
    const std::uint64_t n = g_matrix_stale_count.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n % kMatrixStaleLogSample == 1)
        // #4665 governance-external-review finding (fjarvis, PR #4979): this line is
        // "agent={} rule={} spark_type={}" -- a k=v k=v shape, so the threat here is
        // not just a forged extra PHYSICAL line (log_safe's control-byte-only fold
        // closes that much) but a forged ADJACENT FIELD on this same line via a
        // space or '=' in an operator/agent-controlled value (e.g. a crafted
        // rule_id like "x result=success"). audit_token (web_utils.hpp, forwards to
        // yuzu::log_token) folds space/'='/',' too -- the correct neutraliser for a
        // k=v-shaped line, not log_safe, which this site used before this fix and
        // which the #4665 tripwire's own allowlist of "log_safe(" as safe made
        // invisible to the regression net. Do not revert to log_safe here.
        spdlog::info("guardian: platform support-matrix stale vs. agent-observed reality — "
                     "agent={} rule={} spark_type={} (metric_label={}) already reports real "
                     "status; suppressed a synthetic not-implemented double-count (occurrence {})",
                     audit_token(agent_id), audit_token(rule_id),
                     spark_type.empty() ? "<empty>" : audit_token(spark_type),
                     label, n);
}

} // namespace

bool GuardianRoutes::deny_service_scoped_(const httplib::Request& req,
                                          httplib::Response& res) const {
    auto session = auth_fn_(req, res);
    if (!session)
        return true; // auth_fn_ already wrote 401/redirect; caller returns.
    if (session->token_scope_service.empty())
        return false;
    // Write the 403 FIRST, audit after: the audit call is fire-and-forget
    // (a denial's row is not load-bearing for the deny itself), and a THROWING audit_fn must not be able
    // to prevent the 403 from ever being written — a Gate 8 finding on an
    // earlier draft of this function had the audit call first, so an
    // uncaught throw turned the intended 403 into a bare httplib 500 with
    // no response body at all (worse than silence: it also broke the deny).
    res.status = 403;
    // No `.permission`: `kServiceScopeGlobalSafe` is compile-time-empty, so
    // no grant admits a service-scoped caller here — naming one is the false
    // self-remediation claim the routed-concern MUST clause forbids (gov-fix,
    // Gate 8, #2298 PR 3 hardening round). `a4_denial` (not a hand-built
    // `error_json_a4` + bare cid) also fixes a second bug found in the same
    // pass: the hand-built id never reached the X-Correlation-Id header.
    res.set_content(
        detail::a4_denial(res, 403,
                          "service-scoped tokens may not read this fleet-wide Guardian view"),
        "application/json");
    // One shared verb across every fragment this gate covers (data-bearing:
    // status, guards, events, guard/page, baselines, baseline/page; and the
    // create/edit forms: guard-form, baseline-form, baseline/{id}/edit) - a
    // probing service token leaves a trace, not silence, mirroring the REST
    // fleet-wide deny's own denial audit (rest_api_v1.cpp's events route).
    // `req.path` in `detail` disambiguates which fragment was probed, since
    // the verb itself does not. try/catch rather than a fail-closed audit: the 403
    // above is already written, so this is belt-and-suspenders against a throwing
    // sink, not a functional requirement.
    if (audit_fn_) {
        try {
            audit_fn_(req, "guaranteed_state.fragment.access_denied", "denied", "GuaranteedState",
                      "",
                      "fleet-wide Guardian dashboard fragment denied to a service-scoped token "
                      "(path=" +
                          req.path + ")");
        } catch (const std::exception& e) {
            spdlog::warn("guaranteed_state.fragment.access_denied: audit_fn_ threw: {}", e.what());
        } catch (...) {
            spdlog::warn("guaranteed_state.fragment.access_denied: audit_fn_ threw (non-std)");
        }
    }
    return true;
}

bool GuardianRoutes::deny_service_scoped_mutation_(const httplib::Request& req,
                                                    httplib::Response& res,
                                                    const std::string& operation,
                                                    const std::string& audit_action,
                                                    const std::string& target_id) const {
    auto session = auth_fn_(req, res);
    if (!session)
        return true; // auth_fn_ already wrote 401/redirect; caller returns.
    if (session->token_scope_service.empty())
        return false;
    // Write the 403 FIRST, audit after — same throw-safety rationale as
    // deny_service_scoped_ above.
    res.status = 403;
    // No `.permission`: same reasoning as deny_service_scoped_ above — the
    // allow-list is compile-time-empty, no grant admits this caller.
    res.set_content(
        detail::a4_denial(
            res, 403, "service-scoped tokens may not modify this fleet-wide Guardian resource"),
        "application/json");
    if (audit_fn_) {
        try {
            audit_fn_(req, audit_action, "denied", "GuaranteedState", target_id,
                      "fleet-wide Guardian mutation denied to a service-scoped token (path=" +
                          req.path + ")");
        } catch (const std::exception& e) {
            spdlog::warn("{}: audit_fn_ threw: {}", audit_action, e.what());
        } catch (...) {
            spdlog::warn("{}: audit_fn_ threw (non-std)", audit_action);
        }
    }
    return true;
}

// ── Fragment renderers ───────────────────────────────────────────────────────

std::string GuardianRoutes::render_status_fragment(const std::string& view) const {
    if (!store_ || !store_->is_open())
        return empty_state("Guardian store unavailable", "Check server /healthz.");

    // 7-day window for activity/effectiveness/trend.
    const std::string since = format_iso_utc(now_epoch_seconds() - 7 * 86400);
    const auto activity = store_->rule_activity(since);
    std::unordered_map<std::string, const GuardianRuleActivity*> act;
    for (const auto& a : activity) act[a.rule_id] = &a;

    // Liveness + the SINGLE per-rule compliance rollup, from the pruning-immune status
    // table (offline agent → unknown). Drives "state now", "needs attention", the
    // census, and the drill-downs identically — there is no second, event-log-derived
    // source that could drift out of sync once a quiet guard's events age out.
    // online_os carries each connected agent's platform so we can flag the pairs
    // the agent-side Guardian cannot arm THIS GUARD TYPE on yet as "not
    // implemented" — see guardian::guardian_guard_supported_on_platform.
    const std::unordered_map<std::string, std::string> online_os =
        agents_json_fn_ ? parse_online_agent_os(agents_json_fn_())
                        : std::unordered_map<std::string, std::string>{};
    std::unordered_set<std::string> online;
    online.reserve(online_os.size());
    for (const auto& [aid, aos] : online_os) online.insert(aid);

    // list_rules / agent_rule_statuses are now type-distinguishable (ADR-0038
    // catastrophic-read set): a degraded read renders the same "store
    // unavailable" empty-state as the !store_ guard above, never a silent
    // empty/partial fleet view.
    const auto rules_result = store_->list_rules();
    const auto statuses_result = store_->agent_rule_statuses();
    if (!rules_result || !statuses_result)
        return empty_state("Guardian store degraded", "Check server /healthz.");
    const auto& rules = *rules_result;
    auto by_rule = rollup_by_rule(*statuses_result, online);
    // Pairs that already own a REAL status row — the #4252 exclusion index, built
    // from the SAME status vector rollup_by_rule() just consumed (never a second
    // store query). Feeds has_real_status() below.
    const auto real_status_pairs = status_pair_index(*statuses_result);

    // Deployed Baselines per rule (coverage + per-Guard "deployed"). Computed BEFORE
    // the not-implemented fold because the fold is gated on deployment (below).
    std::unordered_map<std::string, std::vector<std::pair<std::string, std::string>>> deployed_by_rule;
    if (baseline_store_ && baseline_store_->is_open())
        for (const auto& b : baseline_store_->list_deployed_baselines())
            for (const auto& rid : baseline_store_->get_members(b.baseline_id))
                deployed_by_rule[rid].emplace_back(b.baseline_id, b.name);

    // Fold "not yet implemented": for each rule that is a member of a DEPLOYED
    // Baseline, every ONLINE agent the rule targets whose platform Guardian cannot
    // arm THIS rule's guard type is a deployed-but-unenforced (agent, rule) pair —
    // UNLESS the pair already owns a real status row (#4252: e.g. a Linux Service
    // guard, which the agent-side Guardian DOES now arm — treating "unsupported"
    // as "unreported" there double-counted the pair, once as its real state and
    // again as synthetic notimpl). Counted here so the census, the By-Guard /
    // By-Baseline "state now" cells, and the fleet rollup all reflect it — never
    // as compliant, never as offline-unknown. GATED ON DEPLOYMENT (matching the
    // coverage cards): a draft Guard in no deployed Baseline reaches no device, so
    // it owns no device-guard pairs and must not inflate the census denominator /
    // depress the headline % compliant.
    //
    // Also collects, per agent, whether it owns AT LEAST ONE real (i.e. not
    // suppressed by has_real_status) unsupported pair — pair-level attribution
    // for the honesty banner below, so an agent with zero actually-unenforced
    // pairs (e.g. its only deployed guard is a now-supported Linux Service guard)
    // does not trip a banner claiming it enforces nothing (#4252 banner-semantics
    // decision: pair-level, not "any agent on a platform we don't fully support").
    std::unordered_set<std::string> agents_with_notimpl_pair;
    for (const auto& r : rules) {
        if (!deployed_by_rule.count(r.rule_id))
            continue;
        const std::string spark_type = spark_type_of(r.spec_json);
        for (const auto& [aid, aos] : online_os) {
            if (guardian::guardian_guard_supported_on_platform(aos, spark_type) ||
                !guardian::os_target_matches(r.os_target, aos))
                continue;
            if (has_real_status(real_status_pairs, aid, r.rule_id)) {
                note_platform_matrix_stale(metrics_, aid, r.rule_id, spark_type);
                continue;
            }
            ++by_rule[r.rule_id].notimpl;
            agents_with_notimpl_pair.insert(aid);
        }
    }

    auto sech = [](const std::string& t) {
        return "<div class=\"gs-sech\">" + t + "</div>";
    };
    auto card = [](const std::string& num, const char* tone, const std::string& label,
                   const std::string& sub) {
        std::string h = "<div class=\"stat-card\"><div class=\"stat-num " + std::string(tone) +
                        "\">" + num + "</div><div class=\"stat-label\">" + label + "</div>";
        if (!sub.empty())
            h += "<div class=\"stat-sub\">" + sub + "</div>";
        return h + "</div>";
    };
    // Clickable variant: a Fleet stat card that doubles as navigation into the
    // matching status sub-view (onclick → gsGoView, which switches the view tab and
    // pre-applies a filter). Plain onclick — CSP-safe, see project memory on hx-on.
    auto navcard = [](const std::string& num, const char* tone, const std::string& label,
                      const std::string& sub, const std::string& onclick) {
        std::string h = "<div class=\"stat-card stat-card-nav\" onclick=\"" +
                        onclick + "\"><div class=\"stat-num " + std::string(tone) + "\">" + num +
                        "</div><div class=\"stat-label\">" + label + "</div>";
        if (!sub.empty())
            h += "<div class=\"stat-sub\">" + sub + "</div>";
        return h + "</div>";
    };

    // ── By Guard (filterable stats-forward cards) ─────────────────────────
    if (view == "guard") {
        if (rules.empty())
            return empty_state("No Guards yet", "Create a Guard to start enforcing desired state.");
        auto lower = [](std::string s) {
            for (auto& ch : s) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + 32);
            return s;
        };
        int n_drift = 0, n_ok = 0, n_unhealthy = 0, n_nodep = 0;
        std::string cards;
        for (const auto& r : rules) {
            const bool enforcing = r.enforcement_mode == "enforce";
            const auto* a = act.count(r.rule_id) ? act[r.rule_id] : nullptr;
            const auto sit = by_rule.find(r.rule_id);
            const StateRollup s = sit != by_rule.end() ? sit->second : StateRollup{};
            const bool dep = deployed_by_rule.count(r.rule_id) > 0;
            const int64_t tot = s.total();
            std::string st;
            if (!dep) { st = "nodep"; ++n_nodep; }
            else if (s.err > 0) { st = "unhealthy"; ++n_unhealthy; }
            else if (s.drift > 0) { st = "drift"; ++n_drift; }
            else if (s.ok > 0) { st = "ok"; ++n_ok; }
            else st = "unk";
            const std::string rid = html_escape(r.rule_id);

            // Middle column — compliance bar + one-line summary.
            std::string mid;
            if (!dep)
                mid = "<div class=\"gs-legend\">Not in a deployed Baseline</div>";
            else if (tot == 0)
                mid = "<div class=\"gs-legend\">No device reports yet</div>";
            else {
                auto seg = [&](const char* col, int64_t n) -> std::string {
                    if (n <= 0) return {};
                    return "<span style=\"width:" + std::to_string((n * 100) / tot) + "%;background:" + col + "\"></span>";
                };
                std::string sum;
                if (s.err > 0)
                    sum = "<span class=\"gs-bad\">enforcement failing on " +
                          std::to_string(s.err) + "</span>";
                else if (s.drift > 0)
                    sum = "<span class=\"gs-warn\">drifted on " +
                          std::to_string(s.drift) + " of " + std::to_string(tot) + " agents</span>";
                else
                    sum = "<span class=\"gs-ok\">compliant &middot; " +
                          std::to_string(s.ok) + " / " + std::to_string(tot) + "</span>";
                if (s.notimpl > 0)  // macOS/Linux agents the guard targets but can't arm (acb332a)
                    sum += " <span class=\"gs-ni\">&middot; " +
                           std::to_string(s.notimpl) + " not impl</span>";
                if (s.uncertain > 0)
                    sum += " <span class=\"gs-warn\">&middot; " + uncertain_phrase(s.uncertain) +
                           "</span>";
                mid = "<div class=\"gs-pbar\">" + seg("var(--ok)", s.ok) + seg("var(--warn)", s.drift) +
                      seg("var(--bad)", s.err) + seg("var(--faint)", s.unk) + seg(kNotImplColor, s.notimpl) +
                      "</div><div class=\"gs-legend\">" + sum + "</div>";
            }

            std::string pills;
            if (!r.severity.empty())
                pills += "<span class=\"gs-cpill sev-" + html_escape(r.severity) + "\">" + html_escape(r.severity) +
                         "</span>";
            pills += "<span class=\"gs-cpill " + std::string(enforcing ? "enforce" : "observe") + "\">" +
                     (enforcing ? "Enforce" : "Observe") + "</span><span class=\"gs-cpill " +
                     std::string(r.enabled ? "on" : "off") + "\">" +
                     (r.enabled ? "&#9679; enabled" : "&#9675; disabled") + "</span>";

            std::string right = "<div class=\"big\">" +
                (enforcing ? std::to_string(a ? a->remediated : 0) : std::to_string(a ? a->detected : 0)) +
                "</div><div>" + (enforcing ? "remediated" : "detected") + " &middot; 7d</div>"
                "<div class=\"gs-cr-gap\">" +
                (dep ? std::to_string(deployed_by_rule[r.rule_id].size()) + " Baseline(s)" : "not deployed") +
                "</div><div class=\"gs-view\">View &rarr;</div>";

            cards += "<a class=\"gs-card\" href=\"/guardian/guard/" + rid + "\" data-gstate=\"" + st +
                     "\" data-gsev=\"" + html_escape(r.severity) + "\" data-gmode=\"" +
                     std::string(enforcing ? "enforce" : "observe") + "\" data-gname=\"" +
                     html_escape(lower(r.name)) + "\"><div><div class=\"gs-card-name\">" + html_escape(r.name) +
                     "</div><div class=\"gs-cpills\">" + pills + "</div></div><div>" + mid +
                     "</div><div class=\"gs-cr\">" + right + "</div></a>";
        }
        const int total = static_cast<int>(rules.size());
        return "<div class=\"gs-filterbar\">"
               "<input id=\"gs-guard-q\" type=\"search\" placeholder=\"Search guards&hellip;\" "
               "oninput=\"gsGuardFilter()\"><div class=\"gs-chips\">"
               "<span class=\"gs-chip on\" data-gstate=\"all\" onclick=\"gsGuardState(this)\">All " +
               std::to_string(total) + "</span><span class=\"gs-chip\" data-gstate=\"drift\" "
               "onclick=\"gsGuardState(this)\">Drifting " + std::to_string(n_drift) +
               "</span><span class=\"gs-chip\" data-gstate=\"ok\" onclick=\"gsGuardState(this)\">Compliant " +
               std::to_string(n_ok) + "</span><span class=\"gs-chip\" data-gstate=\"unhealthy\" "
               "onclick=\"gsGuardState(this)\">Unhealthy " + std::to_string(n_unhealthy) +
               "</span><span class=\"gs-chip\" data-gstate=\"nodep\" onclick=\"gsGuardState(this)\">Not deployed " +
               std::to_string(n_nodep) + "</span></div>"
               "<select id=\"gs-guard-sev\" onchange=\"gsGuardFilter()\"><option value=\"all\">Any severity</option>"
               "<option value=\"critical\">Critical</option><option value=\"high\">High</option>"
               "<option value=\"medium\">Medium</option><option value=\"low\">Low</option></select>"
               "<select id=\"gs-guard-mode\" onchange=\"gsGuardFilter()\"><option value=\"all\">Any mode</option>"
               "<option value=\"observe\">Observe</option><option value=\"enforce\">Enforce</option></select>"
               "<span class=\"gs-rescount\" id=\"gs-guard-rc\">" + std::to_string(total) + " of " +
               std::to_string(total) + " guards</span></div><div class=\"gs-list\">" + cards + "</div>";
    }

    // ── By Baseline (stats-forward cards) ─────────────────────────────────
    if (view == "baseline") {
        if (!baseline_store_ || !baseline_store_->is_open())
            return empty_state("Baseline store unavailable", "Check server /healthz.");
        auto baselines = baseline_store_->list_baselines();
        if (baselines.empty())
            return empty_state("No Baselines yet", "Create a Baseline to deploy Guards.");
        std::string cards;
        for (const auto& b : baselines) {
            const bool deployed = b.lifecycle == kBaselineDeployed;
            auto members = baseline_store_->get_members(b.baseline_id);
            int64_t det = 0;
            int guards_drifting = 0;
            StateRollup bc; // member rollup → baseline compliance
            for (const auto& rid : members) {
                if (auto it = act.find(rid); it != act.end()) det += it->second->detected;
                if (auto it = by_rule.find(rid); it != by_rule.end()) {
                    bc.ok += it->second.ok; bc.drift += it->second.drift;
                    bc.err += it->second.err; bc.unk += it->second.unk;
                    bc.notimpl += it->second.notimpl;
                    bc.uncertain += it->second.uncertain;
                    if (it->second.drift > 0 || it->second.err > 0) ++guards_drifting;
                }
            }
            const int64_t tot = bc.total();
            const std::string bid = html_escape(b.baseline_id);

            std::string mid;
            if (!deployed)
                mid = "<div class=\"gs-legend\">Draft &mdash; deploy to start reporting</div>";
            else if (tot == 0)
                mid = "<div class=\"gs-legend\">No device check-ins yet</div>";
            else {
                auto seg = [&](const char* col, int64_t n) -> std::string {
                    if (n <= 0) return {};
                    return "<span style=\"width:" + std::to_string((n * 100) / tot) + "%;background:" + col + "\"></span>";
                };
                const int pct = static_cast<int>((bc.ok * 100) / tot);
                mid = "<div class=\"gs-pbar\">" + seg("var(--ok)", bc.ok) +
                      seg("var(--warn)", bc.drift) + seg("var(--bad)", bc.err) +
                      seg("var(--faint)", bc.unk) + seg(kNotImplColor, bc.notimpl) +
                      "</div><div class=\"gs-legend\">" + std::to_string(pct) +
                      "% compliant &middot; <span class=\"gs-warn\">" +
                      std::to_string(guards_drifting) + " of " + std::to_string(members.size()) +
                      " guards drifting</span>" +
                      (bc.notimpl > 0 ? " <span class=\"gs-ni\">&middot; " +
                                            std::to_string(bc.notimpl) + " not impl</span>"
                                      : std::string{}) +
                      (bc.uncertain > 0 ? " <span class=\"gs-warn\">&middot; " +
                                              uncertain_phrase(bc.uncertain) + "</span>"
                                        : std::string{}) +
                      "</div>";
            }

            std::string right = "<div class=\"big\">" + std::to_string(members.size()) +
                "</div><div>guards</div><div class=\"gs-cr-gap\">" + std::to_string(det) +
                " drift events &middot; 7d</div><div class=\"gs-cr-gap\">" +
                (deployed && b.deployed_at > 0
                     ? "deployed " + html_escape(format_iso_utc(b.deployed_at).substr(0, 10))
                     : "never deployed") +
                "</div><div class=\"gs-view\">View &rarr;</div>";

            const std::string life = std::string("<span class=\"gs-cpill") + (deployed ? " on" : "") + "\">" +
                (deployed ? "&#9679; deployed" : "&#9675; draft") + "</span>";
            const std::string pending =
                baseline_members_drifted(b.lifecycle, b.deployed_snapshot, members)
                    ? "<span class=\"gs-cpill sev-medium\">changes pending</span>"
                    : "";

            cards += "<a class=\"gs-card\" href=\"/guardian/baseline/" + bid +
                     "\"><div><div class=\"gs-card-name\">" + html_escape(b.name) + "</div>" +
                     (b.description.empty() ? "" : "<div class=\"gs-card-sub\">" + html_escape(b.description) + "</div>") +
                     "<div class=\"gs-cpills\">" + life + pending + "</div></div><div>" + mid +
                     "</div><div class=\"gs-cr\">" + right + "</div></a>";
        }
        return "<div class=\"gs-list\">" + cards + "</div>";
    }

    // ── Fleet (default) ───────────────────────────────────────────────────
    int deployed_guards = 0;
    for (const auto& r : rules)
        if (deployed_by_rule.count(r.rule_id)) ++deployed_guards;
    const int total_guards = static_cast<int>(rules.size());
    int bl_total = 0, bl_deployed = 0;
    if (baseline_store_ && baseline_store_->is_open())
        for (const auto& b : baseline_store_->list_baselines()) {
            ++bl_total;
            if (b.lifecycle == kBaselineDeployed) ++bl_deployed;
        }
    const int agents = static_cast<int>(online.size()); // connected agents (registry)

    // Census + "needs attention" in ONE pass over the LIVE rules, from the shared
    // by_rule rollup. A status row with no live guard (the guard was deleted between the
    // two reads) is simply never looked up, so the fleet total stays consistent with the
    // By-Guard table; and because the rollup is the status table (not the prunable event
    // log), a quiet guard does not vanish from "needs attention" once its events age out.
    int64_t cc_ok = 0, cc_drift = 0, cc_err = 0, cc_unk = 0, cc_notimpl = 0, cc_uncertain = 0;
    int guards_drifting = 0, drift_instances = 0, guards_errored = 0;
    int guards_errored_offline = 0; // errored on offline agents only (#7553)
    for (const auto& r : rules) {
        auto it = by_rule.find(r.rule_id);
        if (it == by_rule.end()) continue;
        const StateRollup& c = it->second;
        cc_ok += c.ok; cc_drift += c.drift; cc_err += c.err; cc_unk += c.unk; cc_notimpl += c.notimpl;
        cc_uncertain += c.uncertain;
        if (c.drift > 0) { ++guards_drifting; drift_instances += static_cast<int>(c.drift); }
        if (c.err > 0) ++guards_errored;
        else if (c.off_err > 0) ++guards_errored_offline;
    }
    // notimpl is IN the denominator on purpose: you are not "100% compliant" when
    // targeted Macs/Linux boxes can't be enforced, so the headline % must drop.
    const int64_t cc_total = cc_ok + cc_drift + cc_err + cc_unk + cc_notimpl;

    // Agents that own AT LEAST ONE real, currently-unenforced (agent, rule) pair
    // (from the notimpl fold above — #4252 pair-level attribution), grouped by
    // display name (macOS / Linux) for the honesty banner below. std::map for a
    // stable, alphabetical order. Deliberately NOT "any connected agent on a
    // platform we don't fully support everything on" — that agent-level rule
    // would trip the banner for an agent whose only deployed guard IS supported
    // on its platform (e.g. a Linux box running only a Service guard), which is
    // exactly the double-count class #4252 fixes, just on the banner instead of
    // the census.
    std::map<std::string, int> notimpl_agents;
    for (const auto& aid : agents_with_notimpl_pair)
        if (auto it = online_os.find(aid); it != online_os.end())
            ++notimpl_agents[guardian::platform_display_name(it->second)];
    int notimpl_agent_total = 0;
    for (const auto& [name, n] : notimpl_agents) notimpl_agent_total += n;

    int64_t det = 0, rem = 0, fail = 0;
    for (const auto& a : activity) { det += a.detected; rem += a.remediated; fail += a.failed; }
    const int success_pct = (rem + fail > 0) ? static_cast<int>((rem * 100) / (rem + fail)) : 100;

    // Guards (live rules) with at least one represented pair whose ordering cannot be proven or
    // whose retained event is not yet reflected: counted from the SAME status vector as above.
    int guards_uncertain = 0;
    {
        std::unordered_set<std::string> live_rules, uncertain_rules;
        for (const auto& r : rules)
            live_rules.insert(r.rule_id);
        for (const auto& st : *statuses_result)
            if ((st.order_uncertain || st.projection_pending) && live_rules.count(st.rule_id))
                uncertain_rules.insert(st.rule_id);
        guards_uncertain = static_cast<int>(uncertain_rules.size());
    }

    std::string html;
    html +=
        "<div class=\"gs-worst\">"
        "<span class=\"worst-badge " +
        std::string(worst_badge_class(guards_drifting, static_cast<int>(fail), guards_errored,
                                      guards_uncertain)) +
        "\">" +
        worst_badge_label(guards_drifting, static_cast<int>(fail), guards_errored,
                          guards_uncertain) +
        "</span><span class=\"gs-meta\">activity window: last 7 days" +
        (guards_uncertain > 0 ? " &middot; " + std::to_string(guards_uncertain) +
                                    " guard(s) with uncertain ordering or an unreflected verdict"
                              : std::string()) +
        "</span></div>";

    // Honesty banner: guard support is per GUARD TYPE, not a blanket "Windows
    // only" (Registry/File are Windows-only; Service also runs on Linux, but not
    // macOS — guardian::guardian_guard_supported_on_platform is the single
    // source), and deploy is fleet-wide — so without this an operator who
    // deploys a Baseline could read it as protecting the whole fleet when a
    // connected agent's deployed guard(s) enforce nothing on its platform. State
    // it plainly, with the per-platform count of agents that actually own an
    // unenforced pair (pair-level, #4252), so a no-op platform is never mistaken
    // for an armed one — and Guardian's real Linux Service support is never
    // mistaken for a blanket capability it doesn't have either.
    if (notimpl_agent_total > 0) {
        std::string breakdown;
        for (const auto& [name, n] : notimpl_agents) {
            if (!breakdown.empty()) breakdown += " &middot; ";
            breakdown += html_escape(name) + " " + std::to_string(n);
        }
        html += "<div class=\"gs-banner ni\"><b>" + std::to_string(notimpl_agent_total) +
                "</b> connected agent(s) have a deployed Guard that can't arm on their platform (" +
                breakdown + ") &mdash; those Guards are <b>no-ops</b> there, so they are "
                "<b>not enforced</b> and never count as compliant. Registry and File Guards run on "
                "<b>Windows only</b>; Service Guards also run on Linux, but not macOS."
                "</div>";
    }

    html += sech("Coverage");
    html += "<div class=\"stat-cards\">";
    html += navcard(std::to_string(total_guards), "info", "Guards",
                    std::to_string(deployed_guards) + " deployed &middot; " +
                        std::to_string(total_guards - deployed_guards) + " not",
                    "gsGoView('guard')");
    html += navcard(std::to_string(bl_total), "info", "Baselines",
                    std::to_string(bl_deployed) + " deployed &middot; " +
                        std::to_string(bl_total - bl_deployed) + " draft",
                    "gsGoView('baseline')");
    html += navcard(std::to_string(agents), "mute", "Agents", "known to the server",
                    "window.location='/viz/fleet'");
    html += "</div>";

    // ── Compliance census ── proportion bar + legend (NOT a donut), from the
    // per-(agent,rule) status feed. Figures count each pair at the verdict its event order
    // projected, that reached the census, with uncertain or pending pairs flagged; they are not a
    // live probe.
    html += sech("Compliance &mdash; verdict projected by event order (uncertain or pending pairs "
                 "are flagged)");
    if (cc_total == 0) {
        html += "<div class=\"gs-hint\">No device "
                "check-ins recorded yet &mdash; as deployed agents report each Guard's state (on change, "
                "piggybacked on the heartbeat) the breakdown appears here.</div>";
    } else {
        const int ok_pct = static_cast<int>((cc_ok * 100) / cc_total);
        // flex:N segments fill the bar exactly in proportion — no integer-% rounding gap.
        auto seg = [](int64_t n, const char* col, const std::string& inner) -> std::string {
            if (n <= 0) return std::string{};
            return "<div style=\"flex:" + std::to_string(n) + ";background:" + col + "\">" + inner +
                   "</div>";
        };
        html += "<div class=\"gs-cbar\">";
        html += seg(cc_ok, "var(--ok)", std::to_string(ok_pct) + "% compliant");
        html += seg(cc_drift, "var(--warn)", "");
        html += seg(cc_err, "var(--bad)", "");
        html += seg(cc_unk, "var(--faint)", "");
        html += seg(cc_notimpl, kNotImplColor, "");
        html += "</div>";
        auto leg = [](const char* col, const char* lbl, int64_t n, const std::string& extra) {
            return "<span><i style=\"background:" + std::string(col) + "\"></i>" +
                   lbl + " <b>" + std::to_string(n) + "</b>" + extra + "</span>";
        };
        html += "<div class=\"gs-leg\">";
        html += leg("var(--ok)", "Compliant", cc_ok, "");
        html += leg("var(--warn)", "Drifted", cc_drift, "");
        html += leg("var(--bad)", "Error", cc_err, "");
        html += leg("var(--faint)", "Unknown", cc_unk,
                    " <span>(agent offline &mdash; last state stale)</span>");
        if (cc_notimpl > 0)
            html += leg(kNotImplColor, "Not implemented", cc_notimpl,
                        " <span>(macOS / Linux &mdash; guard is a no-op on the "
                        "agent)</span>");
        html += "</div>";
        html += "<div class=\"gs-hint\">" + std::to_string(cc_total) +
                " device-guard checks across " + std::to_string(agents) +
                " online agent(s), at the verdict each pair's event order projected." +
                (cc_uncertain > 0 ? " " + uncertain_phrase(cc_uncertain) + "." : "") +
                (cc_notimpl > 0 ? " The compliant share is of all targeted device-guard pairs, "
                                  "including the unenforceable ones."
                                : "") +
                "</div>";
    }

    html += sech("Needs attention");
    html += "<div class=\"stat-cards\">";
    html += navcard(std::to_string(guards_drifting), guards_drifting ? "warn" : "good", "Guards drifting",
                    "on " + std::to_string(drift_instances) + " agent(s) now",
                    "gsGoView('guard','drift')");
    // "Enforcement failures" is a 7-day remediation-failure count, which is a
    // different population than the current-state `unhealthy` (err>0) chip — route
    // it to `drift` (the guards that needed remediation) so the card never lands on
    // an empty filtered list (gov Gate-4 happy/UP-7/consistency).
    html += navcard(std::to_string(fail), fail ? "bad" : "good", "Enforcement failures", "last 7d",
                    "gsGoView('guard','drift')");
    html += navcard(std::to_string(guards_errored), guards_errored ? "bad" : "good", "Unhealthy Guards",
                    "errored / watch-deaf now" +
                        (guards_errored_offline > 0
                             ? " &middot; " + std::to_string(guards_errored_offline) +
                                   " more on offline agents only"
                             : std::string{}),
                    "gsGoView('guard','unhealthy')");
    html += "</div>";

    // Last 24 hours: one more rule_activity() call with a 24 h window (the 7-day
    // call above is shared by every per-guard figure). "Auto-reverted" is the
    // remediated count; both read the same drift-event log as the 7-day cards.
    int64_t det24 = 0, rem24 = 0, fail24 = 0;
    for (const auto& a : store_->rule_activity(format_iso_utc(now_epoch_seconds() - 86400))) {
        det24 += a.detected;
        rem24 += a.remediated;
        fail24 += a.failed;
    }
    html += sech("Drift activity (24h)");
    html += "<div class=\"stat-cards\">";
    html += card(std::to_string(det24), "warn", "Drift events", "last 24 hours");
    html += card(std::to_string(rem24), "good", "Auto-reverted", "remediated by enforce Guards");
    html += card(std::to_string(fail24), "bad", "Enforcement failed", "last 24 hours");
    html += "</div>";

    html += sech("Enforcement effectiveness (7d)");
    html += "<div class=\"stat-cards\">";
    html += card(std::to_string(det), "warn", "Drift detected", "");
    html += card(std::to_string(rem), "good", "Remediated", "");
    html += card(std::to_string(fail), "bad", "Enforcement failed", "");
    html += card(std::to_string(success_pct) + "%", "good", "Enforcement success",
                 std::to_string(rem) + " / " + std::to_string(rem + fail));
    html += "</div>";

    // 7-day remediation trend (bars). Build today-6 .. today buckets.
    std::unordered_map<std::string, GuardianDayCount> dmap;
    for (const auto& d : store_->daily_remediations(since)) dmap[d.day] = d;
    int64_t dmax = 1;
    struct Bucket { std::string label; int64_t rem; int64_t fail; };
    std::vector<Bucket> buckets;
    for (int i = 6; i >= 0; --i) {
        const std::string iso = format_iso_utc(now_epoch_seconds() - i * 86400);
        const std::string day = iso.substr(0, 10);
        const auto it = dmap.find(day);
        const int64_t r = it != dmap.end() ? it->second.remediated : 0;
        const int64_t f = it != dmap.end() ? it->second.failed : 0;
        dmax = std::max<int64_t>(dmax, r + f);
        buckets.push_back({iso.substr(5, 5), r, f});  // MM-DD
    }
    html += sech("Remediations trend (7d)");
    html += "<div class=\"gs-trend\">";
    for (const auto& b : buckets) {
        const int h = static_cast<int>(((b.rem + b.fail) * 72) / dmax);
        const int rh = (b.rem + b.fail) ? static_cast<int>((b.rem * 100) / (b.rem + b.fail)) : 0;
        html += "<div><div class=\"bar\" style=\"height:" + std::to_string(h) + "px\">"
                "<div style=\"height:" + std::to_string(rh) + "%;background:var(--ok)\"></div>"
                "<div style=\"height:" + std::to_string(100 - rh) + "%;background:var(--bad)\"></div></div>"
                "<small>" + b.label + "</small></div>";
    }
    html += "</div>";
    html += "<div class=\"gs-leg\"><span><i style=\"background:var(--ok)\"></i>enforced</span>"
            "<span><i style=\"background:var(--bad)\"></i>failed</span></div>";

    // Data-source honesty: compliance is the per-(agent,rule) status feed (agents
    // report a Guard's state only when it CHANGES — nothing in steady state, so it is
    // network-kind); effectiveness + trend are the drift-event log. Offline agents'
    // last-known states count as Unknown until they re-report.
    html += "<div class=\"mock-note\">Compliance reflects each Guard's last reported state (agents send a "
            "state only when it <em>changes</em>, piggybacked on the heartbeat &mdash; no steady-state "
            "chatter). Effectiveness &amp; the 7-day trend come from the drift-event log. Offline agents "
            "show as Unknown until they re-report.</div>";
    return html;
}

std::string GuardianRoutes::render_guards_fragment() const {
    // Three honest non-list states, each distinct: store absent/closed, read
    // degraded (never shown as "no Guards"), and a live empty store.
    if (!store_ || !store_->is_open())
        return empty_state("Guardian store unavailable", "Check server /healthz.");
    auto rules_result = store_->list_rules();
    if (!rules_result)
        return empty_state("Guards temporarily unavailable",
                           "The Guardian store is degraded, so the Guard list cannot be read. "
                           "Check server /healthz.");
    if (rules_result->empty())
        return empty_state("No Guards defined yet",
                           "Create a Guard to start enforcing desired state across the fleet.");

    std::string html = "<div class=\"guard-list\">";
    const auto& rules = *rules_result;
    // Precompute, per guard rule_id, the DEPLOYED Baselines that contain it
    // (id + name) — one pass over deployed baselines rather than a query per
    // guard — so each row can render "Deployed: <baseline links>".
    std::unordered_map<std::string, std::vector<std::pair<std::string, std::string>>>
        deployed_by_rule;
    if (baseline_store_ && baseline_store_->is_open())
        for (const auto& b : baseline_store_->list_deployed_baselines())
            for (const auto& mid : baseline_store_->get_members(b.baseline_id))
                deployed_by_rule[mid].emplace_back(b.baseline_id, b.name);

    for (const auto& r : rules) {
        const std::string os = r.os_target.empty() ? "ALL"
                               : (r.os_target == "windows" ? "W"
                                  : r.os_target == "linux"  ? "L"
                                  : r.os_target == "macos"  ? "M" : r.os_target);
        const bool on = r.enabled;
        // Mode is the guard's immutable posture: Observe (watch/audit — empty/
        // unknown renders Observe, never a false-green Enforce; C1/B2) or
        // Enforce. Coloured by posture (CSS .gi-mode.observe/.enforce).
        const bool enforcing = (r.enforcement_mode == "enforce");
        const std::string mode_label = enforcing ? "Enforce" : "Observe";
        const char* mode_cls = enforcing ? "enforce" : "observe";
        const std::string rid = html_escape(r.rule_id);

        // Deployment line: the deployed Baselines that deliver this guard, as
        // links to each baseline's view; otherwise an honest "not deployed".
        std::string deploy_html;
        if (auto dit = deployed_by_rule.find(r.rule_id);
            dit != deployed_by_rule.end() && !dit->second.empty()) {
            deploy_html = "<span class=\"gi-dep-on\">&#9679; Deployed:</span> ";
            bool first = true;
            for (const auto& [bid, bname] : dit->second) {
                if (!first) deploy_html += ", ";
                first = false;
                deploy_html += "<a class=\"gi-bl\" href=\"/guardian/baseline/" +
                               html_escape(bid) + "\">" + html_escape(bname) + "</a>";
            }
        } else {
            deploy_html = "<span class=\"gi-dep-off\">&#9675; not deployed</span>";
        }

        // Left content column carries the detail-nav (clicking it opens the
        // guard); the control button (gi-right) and baseline links (gi-deploy)
        // are outside it, so they keep their own click behaviour.
        html += "<div class=\"guard-item\">"
                "<div class=\"gi-main\">"
                "<div class=\"gi-left\" "
                "onclick=\"window.location='/guardian/guard/" + rid + "'\">"
                "<div class=\"gi-row1\">"
                "<span class=\"guard-name\">" + html_escape(r.name) + "</span>"
                "<span class=\"gi-mode " + std::string(mode_cls) + "\">" + mode_label +
                "</span></div>"
                "<div class=\"gi-meta\">"
                "<span>" + html_escape(r.severity.empty() ? "medium" : r.severity) + "</span>"
                "<span class=\"guard-os\">" + html_escape(os) + "</span>"
                "</div></div>"
                "<div class=\"gi-right\">"
                "<span class=\"gi-state " + std::string(on ? "on" : "off") + "\">" +
                (on ? "Enabled" : "Disabled") + "</span>"
                "<button class=\"btn btn-secondary gi-act\" "
                "hx-post=\"/fragments/guardian/guard/" + rid + "/enabled?value=" +
                (on ? "0" : "1") +
                "\" hx-target=\"#guardian-guards\" hx-swap=\"innerHTML\" hx-confirm=\"" +
                (on ? "Disable" : "Enable") +
                " this Guard? The setting is saved now, but it only reaches agents on the "
                "next Baseline deploy or reconcile.\">" +
                (on ? "Disable" : "Enable") + "</button>"
                "</div></div>"
                "<div class=\"gi-deploy\">" + deploy_html + "</div>"
                "</div>";
    }

    html += "</div>";
    return html;
}

void GuardianRoutes::apply_guard_change(const httplib::Request& req, httplib::Response& res,
                                        const std::string& rule_id, bool enabled) {
    // Error responses return 200 with an inline banner PREPENDED to the
    // re-rendered guard list. The dashboard's htmx config does not swap 4xx/5xx
    // bodies (responseHandling swap:false), so a 4xx/5xx error fragment would
    // silently never render and the operator would get no feedback (governance
    // S1). 200 + banner + list keeps the list visible and shows what failed.
    auto fail = [this, &res](const std::string& msg) {
        res.status = 200;
        res.set_content("<div class=\"gs-error-banner gs-banner err\">" +
                            html_escape(msg) + "</div>" + render_guards_fragment(),
                        "text/html; charset=utf-8");
    };

    if (!store_ || !store_->is_open())
        return fail("Guardian store unavailable.");
    // get_rule is now three-state (ADR-0038): found / genuinely absent / degraded.
    auto rule = store_->get_rule(rule_id);
    if (!rule)
        return fail("Guardian store degraded.");
    if (!*rule)
        return fail("No such Guard: " + rule_id);

    // The row as read: the store lands the rewrite below only while the stored rule still equals
    // it, so a parallel edit is refused instead of reverted by this whole-row write (#8952 D-up-1).
    const GuaranteedStateRuleRow read_rule = **rule;
    (*rule)->enabled = enabled;
    // ADR-0033 §9: no audit row, no mutation. Disabling an enforcing Guard is the most
    // security-relevant change here, so it must not be the unaudited route around the
    // fail-closed edit dialog. `fail` carries the Sec-Audit-Failed header already set.
    const std::string audit_detail = std::string(enabled ? "enabled=true" : "enabled=false") +
                                     " (state-only; applies on next deploy/reconcile)";
    if (!detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.rule.update",
                                       "success", "GuaranteedState", rule_id, audit_detail))
        return fail("The audit record could not be written, so the change was not applied. "
                    "Try again.");
    if (auto r = store_->update_rule(**rule, &read_rule); !r) {
        if (guardian_rule_error_is_store_fault(r.error())) {
            spdlog::warn("guaranteed_state.rule.update store failure: {}",
                         ::yuzu::log_key_token(r.error()));
            (void)detail::emit_behavioral_audit(audit_fn_, req, res,
                                                "guaranteed_state.rule.update", "failure",
                                                "GuaranteedState", rule_id,
                                                std::string(kGuardianTokenStoreError));
            return fail("The rule store is unavailable. Try again shortly.");
        }
        const bool conflict = is_conflict_error(r.error());
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, "guaranteed_state.rule.update", "failure", "GuaranteedState",
            rule_id, conflict ? std::string(kGuardianTokenConflict) : r.error());
        return fail("Update failed: " + std::string(strip_conflict_prefix(r.error())));
    }

    // STATE-ONLY (no push). A Guard's enabled flag is global state, not an
    // individual deploy — Guards are not deployable on their own; only Baselines
    // are (docs/guardian-baseline-model.md). The change persists now and takes
    // effect on the next Baseline deploy or heartbeat reconcile, both of which
    // re-push the union of *deployed* Baselines' enabled members. (Mode is set at
    // creation and immutable — a different posture is a different Guard — so there
    // is no mode change here.) Audited under its own rule.update verb (written
    // above, before the store write) so "who enabled / disabled this guard" stays
    // queryable.
    res.set_content(render_guards_fragment(), "text/html; charset=utf-8");
}

bool GuardianRoutes::deny_cross_origin_(const httplib::Request& req, httplib::Response& res,
                                        const std::string& audit_action,
                                        const std::string& target_id) const {
    const std::string origin = req.get_header_value("Origin");
    const std::string referer = req.get_header_value("Referer");
    const bool same_site =
        !(origin.empty() && referer.empty()) &&
        origin_is_same_site(req.get_header_value("Host"), origin, referer, csrf_trusted_origins_);
    if (same_site)
        return false;
    res.status = 403;
    res.set_content(detail::a4_denial(res, 403, "cross-origin request refused"),
                    "application/json");
    if (audit_fn_) {
        try {
            audit_fn_(req, audit_action, "denied", "GuaranteedState", target_id, "csrf_denied");
        } catch (const std::exception& e) {
            spdlog::warn("{}: audit_fn_ threw: {}", audit_action, e.what());
        } catch (...) {
            spdlog::warn("{}: audit_fn_ threw (non-std)", audit_action);
        }
    }
    return true;
}

namespace {
/// The audit row could not be written, so the mutation was not applied (503 +
/// `Sec-Audit-Failed: true`, set by emit_behavioral_audit).
void audit_unavailable(httplib::Response& res) {
    res.status = 503;
    res.set_content(detail::a4_error(res,
                                     "audit record could not be written; the change was not "
                                     "applied",
                                     {.retry_after_ms = 5000, .remediation = "retry the request"}),
                    "application/json");
}
} // namespace

void GuardianRoutes::update_guard_action(const httplib::Request& req, httplib::Response& res,
                                         const std::string& rule_id) {
    static constexpr const char* kVerb = "guaranteed_state.rule.update";
    auto fail = [&](int status, const std::string& msg) {
        res.status = status;
        res.set_content(detail::a4_error(res, msg), "application/json");
        audit_fn_(req, kVerb, "denied", "GuaranteedState", rule_id, msg);
    };
    auto session = auth_fn_(req, res);
    if (!session)
        return;
    if (step_up_fn_ && !step_up_fn_(req, res, *session, "POST /fragments/guardian/guard/{id}/update"))
        return; // step-up wrote the 401 envelope (or the redirect)
    if (!store_ || !store_->is_open()) {
        res.status = 503;
        res.set_content(detail::a4_error(res, "Guardian store unavailable"), "application/json");
        return;
    }
    auto found = store_->get_rule(rule_id);
    if (!found) {
        res.status = 503;
        res.set_content(detail::a4_error(res, "Guardian store degraded"), "application/json");
        return;
    }
    if (!*found)
        return fail(404, "rule not found");
    auto updated = **found;

    auto get = [&](const char* k) -> std::string {
        return req.has_param(k) ? req.get_param_value(k) : std::string{};
    };
    // Mode (Watch/Enforce) is immutable: echoing the current value is fine, a
    // different one is a 400, never a silent flip (same rule as the REST PUT).
    if (req.has_param("mode")) {
        std::string m = get("mode");
        if (m == "watch")
            m = "audit";
        if (m != updated.enforcement_mode)
            return fail(400, "mode is immutable — create a new Guard for a different posture "
                             "(Watch vs Enforce)");
    }
    if (req.has_param("name")) {
        updated.name = get("name");
        if (updated.name.empty())
            return fail(400, "Name is required.");
        // The edit dialog always posts the name, so an unchanged name is never refused: a rule
        // stored with a longer name before the bound existed stays editable (the other fields).
        if (updated.name.size() > guardian::kRuleNameMaxBytes && updated.name != (**found).name)
            return fail(400, std::string(guardian::kRuleNameText) + ".");
    }
    if (req.has_param("enabled")) {
        // Closed 0/1: any other value must not silently disable an enforcing Guard.
        const std::string ev = get("enabled");
        if (ev != "0" && ev != "1")
            return fail(400, "enabled must be 0 or 1");
        updated.enabled = ev == "1";
    }
    if (req.has_param("severity")) {
        const std::string sv = get("severity");
        // Closed enum: severity renders into a CSS class (same as create).
        if (!guardian::rule_severity_ok(sv))
            return fail(400, "Severity must be critical, high, medium or low.");
        updated.severity = sv;
    }
    updated.version = (*found)->version + 1;

    // Single source with the REST PUT and the create form. A metadata-only body
    // (no spark/assertion/remediation) returns structured=false and keeps the stored spec.
    auto spec = guardian::derive_rule_spec(nlohmann::json::object(), updated.name,
                                           updated.version, updated.enabled,
                                           updated.enforcement_mode);
    if (spec.error)
        return fail(400, spec.error->message);
    // derive_rule_spec did not run the assertion validator over the stored spec, so
    // re-check an enforce Guard against the dangerous-target denylist (contract §6).
    if (updated.enforcement_mode == "enforce")
        if (std::string why = guardian::dangerous_enforce_in_spec(updated.spec_json); !why.empty())
            return fail(400, "enforce mode not permitted: this guard targets " + why);

    updated.updated_at = format_iso_utc(now_epoch_seconds());
    updated.updated_by = session->username;
    // ADR-0033 §9: a mutating capability fails closed on audit failure, so the row
    // is written BEFORE the store write and a lost row refuses the change. The row
    // asserts "authorised and attempted" (rest_audit.hpp, #4858); a store failure
    // below adds a "failure" row rather than leaving a bare "success".
    if (!detail::emit_behavioral_audit(audit_fn_, req, res, kVerb, "success", "GuaranteedState",
                                       rule_id, updated.name))
        return audit_unavailable(res);
    if (auto r = store_->update_rule(updated, &**found); !r) {
        if (guardian_rule_error_is_store_fault(r.error())) {
            spdlog::warn("guaranteed_state.rule.update store failure: {}",
                         ::yuzu::log_key_token(r.error()));
            res.status = 503;
            res.set_content(
                detail::a4_error(res, "Guardian rule store unavailable",
                                 detail::A4ErrorOpts{.retry_after_ms = mcp::kMcpStoreFaultRetryMs,
                                                     .remediation = "retry shortly"}),
                "application/json");
            (void)detail::emit_behavioral_audit(audit_fn_, req, res, kVerb, "failure",
                                                "GuaranteedState", rule_id,
                                                std::string(kGuardianTokenStoreError));
            return;
        }
        const bool conflict = is_conflict_error(r.error());
        res.status = conflict ? 409 : 400;
        res.set_content(detail::a4_error(res, std::string(strip_conflict_prefix(r.error()))),
                        "application/json");
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, kVerb, "failure", "GuaranteedState", rule_id,
            conflict ? std::string(kGuardianTokenConflict) : r.error());
        return;
    }
    res.set_content(nlohmann::json{{"updated", true}, {"version", updated.version}}.dump(),
                    "application/json");
}

void GuardianRoutes::delete_guard_action(const httplib::Request& req, httplib::Response& res,
                                         const std::string& rule_id) {
    static constexpr const char* kVerb = "guaranteed_state.rule.delete";
    auto fail = [&](int status, const std::string& msg) {
        res.status = status;
        res.set_content(detail::a4_error(res, msg), "application/json");
        audit_fn_(req, kVerb, "denied", "GuaranteedState", rule_id, msg);
    };
    auto session = auth_fn_(req, res);
    if (!session)
        return;
    if (step_up_fn_ && !step_up_fn_(req, res, *session, "POST /fragments/guardian/guard/{id}/delete"))
        return;
    if (!store_ || !store_->is_open()) {
        res.status = 503;
        res.set_content(detail::a4_error(res, "Guardian store unavailable"), "application/json");
        return;
    }
    auto found = store_->get_rule(rule_id);
    if (!found) {
        res.status = 503;
        res.set_content(detail::a4_error(res, "Guardian store degraded"), "application/json");
        return;
    }
    if (!*found)
        return fail(404, "rule not found");
    // Typed-name confirm, enforced here as well as in the dialog: the request must
    // carry the Guard's exact name.
    if (!req.has_param("confirm_name") || req.get_param_value("confirm_name") != (*found)->name)
        return fail(400, "type the Guard's exact name to confirm the delete");
    // ADR-0033 §9: audit BEFORE the delete, fail closed (see update_guard_action).
    if (!detail::emit_behavioral_audit(audit_fn_, req, res, kVerb, "success", "GuaranteedState",
                                       rule_id, (*found)->name))
        return audit_unavailable(res);
    if (auto r = store_->delete_rule(rule_id); !r) {
        const bool fault = guardian_rule_error_is_store_fault(r.error());
        if (fault)
            spdlog::warn("guaranteed_state.rule.delete store failure: {}",
                         ::yuzu::log_key_token(r.error()));
        res.status = fault ? 503 : 404;
        res.set_content(fault ? detail::a4_error(res, "Guardian rule store unavailable",
                                                 detail::A4ErrorOpts{
                                                     .retry_after_ms = mcp::kMcpStoreFaultRetryMs,
                                                     .remediation = "retry shortly"})
                              : detail::a4_error(res, r.error()),
                        "application/json");
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, kVerb, "failure", "GuaranteedState", rule_id,
            fault ? std::string(kGuardianTokenStoreError) : r.error());
        return;
    }
    // Does NOT unarm agents already enforcing it (#4304): they keep enforcing until
    // the next push converges them.
    res.set_content(nlohmann::json{{"deleted", true}}.dump(), "application/json");
}

void GuardianRoutes::create_guard_from_form(const httplib::Request& req, httplib::Response& res) {
    auto get = [&](const std::string& k) -> std::string {
        return req.has_param(k) ? req.get_param_value(k) : std::string{};
    };
    // Errors return 200 + the form re-rendered with an inline banner at its top —
    // htmx's swap:false on 4xx/5xx would otherwise drop the body and the operator
    // would see nothing (same convention as apply_guard_change). Re-entry of values
    // is a known wart (the form re-renders blank); the banner names what to fix.
    auto fail = [&res](const std::string& msg) {
        res.status = 200;
        const std::string banner = "<div class=\"gs-error-banner gs-banner err\">" +
                                   html_escape(msg) + "</div>";
        res.set_content(guardian::render_guard_form(banner), "text/html; charset=utf-8");
    };

    // A refused create writes the same `denied` row the REST and MCP twins write
    // (`guaranteed_state.rule.create`, GuaranteedState, detail = the refusal text). No rule id
    // exists yet, so the target is empty, as on the same-site refusal. Set-and-proceed like the
    // dashboard's other denied rows: a lost row sets `Sec-Audit-Failed` and the banner still
    // renders. The text may echo operator-typed form input (the trigger type), so it passes
    // `log_key_token`, which folds control bytes and line breaks before the audit store sees it.
    auto refuse = [&](const std::string& msg) {
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.rule.create",
                                            "denied", "GuaranteedState", std::string{},
                                            ::yuzu::log_key_token(msg));
        fail(msg);
    };

    if (!store_ || !store_->is_open())
        return fail("Guardian store unavailable.");

    const std::string name = get("name");
    if (name.empty())
        return refuse("Name is required.");
    if (name.size() > guardian::kRuleNameMaxBytes)
        return refuse(std::string(guardian::kRuleNameText) + ".");
    // One "Mode" control (Watch | Enforce) replaces the old enforcement-mode +
    // remediation-action pair. Watch = observe & alert (no write-back); Enforce =
    // auto-remediate. The dashboard speaks "Watch"; the stored enforcement_mode
    // value stays "audit" for back-compat (the agent arms enforce only on an exact
    // "enforce" match, so any non-enforce value behaves as observe).
    const bool enforce_mode = get("mode") == "enforce";
    const std::string enforcement_mode = enforce_mode ? "enforce" : "audit";

    // Trigger type IS the assertion type; the schema-driven decoder reads exactly
    // that type's params (namespaced field names), validates required, and derives
    // the paired spark from the assertion family. Single source with render_guard_form.
    const std::string trigger = get("trigger_type").empty() ? "registry-value-equals" : get("trigger_type");
    auto sa = guardian::assemble_spark_assertion(trigger, get);
    if (sa.error)
        return refuse(*sa.error);

    // Remediation params = the resilience policy. Only include fields the operator
    // actually set so blanks fall through to defaults rather than being rejected as
    // a non-numeric "" (lenient-in).
    nlohmann::json rem_params;
    rem_params["mode"] = get("resilience_mode").empty() ? "persist" : get("resilience_mode");
    auto add_num = [&](const char* k) {
        const std::string v = get(k);
        if (!v.empty()) rem_params[k] = v;
    };
    add_num("max_attempts");
    add_num("quiet_reset_s");
    add_num("resume_after_s");
    add_num("backoff_initial_ms");
    add_num("backoff_max_ms");
    add_num("event_debounce_ms");

    const std::string action = enforce_mode ? "enforce" : "alert-only";

    nlohmann::json body;
    body["spark"] = std::move(sa.spark);
    body["assertion"] = std::move(sa.assertion);
    body["remediation"] = {{"type", action}, {"params", std::move(rem_params)}};

    // Single source: the same derivation + resilience validation the REST create
    // uses, so the dashboard and the API produce identical specs.
    auto spec = guardian::derive_rule_spec(body, name, /*version=*/1, /*enabled=*/true,
                                           enforcement_mode);
    if (spec.error)
        return refuse(spec.error->message);

    GuaranteedStateRuleRow row;
    row.rule_id = slugify(name) + "-" + short_id(); // matches [A-Za-z0-9._-]+
    row.name = name;
    row.spec_json = std::move(spec.spec_json);
    row.yaml_source = std::move(spec.yaml_source);
    row.version = 1;
    row.enabled = true;
    row.enforcement_mode = enforcement_mode;
    // Validate severity against the closed enum — the dashboard renders it into a
    // CSS class attribute, so an unconstrained value is an XSS vector (gov sec-H1).
    // Anything not in the closed set (incl. empty/garbage) falls back to medium.
    {
        const std::string sv = get("severity");
        row.severity = guardian::rule_severity_ok(sv) ? sv : "medium";
    }
    // The dashboard create-form doesn't expose an os_target choice, so it always
    // stamps Windows — this predates #4252 and is still correct for two of the
    // three spark types (registry-change RegNotifyChangeKeyValue, file-change
    // ReadDirectoryChangesW ARE Windows-only), but is now a real gap for
    // service-status-change: SystemdServiceGuard arms on Linux too
    // (guardian_guard_supported_on_platform), yet a dashboard-created Service
    // Guard can never reach a Linux agent — only REST/MCP (an explicit
    // os_target in the request body) can author one that does. Not fixed here
    // (dashboard-form scope, not this rollup fix's); device targeting proper is
    // set at the Baseline, not per-Guard, regardless.
    row.os_target = "windows";
    row.scope_expr = ""; // unscoped draft — device targeting is set at the Baseline
    const std::string now = format_iso_utc(now_epoch_seconds());
    row.created_at = now;
    row.updated_at = now;
    const auto session = auth_fn_(req, res);
    if (!session)
        return; // 401 written: the gate's credential is gone, so nothing is created
    row.created_by = session->username;
    row.updated_by = session->username;

    if (auto r = store_->create_rule(row); !r) {
        if (guardian_rule_error_is_store_fault(r.error())) {
            spdlog::warn("guaranteed_state.rule.create store failure: {}",
                         ::yuzu::log_key_token(r.error()));
            (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.rule.create",
                                                "failure", "GuaranteedState", row.rule_id,
                                                std::string(kGuardianTokenStoreError));
            return fail("The rule store is unavailable. Try again shortly.");
        }
        const bool conflict = is_conflict_error(r.error());
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, "guaranteed_state.rule.create", conflict ? "failure" : "denied",
            "GuaranteedState", row.rule_id,
            conflict ? std::string(kGuardianTokenConflict) : r.error());
        return fail("Create failed: " + std::string(strip_conflict_prefix(r.error())));
    }

    (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.rule.create",
                                        "success", "GuaranteedState", row.rule_id,
                                        row.name + " (trigger=" + trigger + ", mode=" +
                                            row.enforcement_mode + ", action=" + action + ")");

    // Success: a confirmation card in the modal, an out-of-band refresh of the
    // guards list, and a toast (the dashboard's HX-Trigger convention).
    res.set_header("HX-Trigger", R"({"showToast":{"message":"Guard created","level":"success"}})");
    std::string html =
        "<div class=\"gs-modal-card\">"
        "<div class=\"gs-modal-header\"><h3>Guard created</h3>"
        "<button type=\"button\" class=\"gs-modal-close\" onclick=\"guardianCloseModal()\" "
        "aria-label=\"Close\">&times;</button></div>"
        "<div class=\"gs-modal-body\"><div class=\"kv\">"
        "<div class=\"k\">Name</div><div>" +
        html_escape(row.name) +
        "</div>"
        "<div class=\"k\">ID</div><div class=\"gs-mono\">" +
        html_escape(row.rule_id) +
        "</div>"
        "<div class=\"k\">Trigger</div><div>" +
        html_escape(trigger) +
        "</div>"
        "<div class=\"k\">Mode</div><div>" +
        std::string(enforce_mode ? "Enforce" : "Observe") + "</div></div>"
        "<div class=\"mock-note\">Created unscoped (draft). Add it to a Baseline to deploy it to "
        "agents.</div></div>"
        "<div class=\"gs-modal-footer\">"
        "<button type=\"button\" class=\"btn btn-secondary\" "
        "hx-get=\"/fragments/guardian/guard-form\" hx-target=\"#guardian-modal-content\" "
        "hx-swap=\"innerHTML\">Create another</button>"
        "<button type=\"button\" class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">"
        "Close</button></div></div>"
        "<div id=\"guardian-guards\" hx-swap-oob=\"innerHTML\">" +
        render_guards_fragment() + "</div>";
    res.set_content(html, "text/html; charset=utf-8");
}

namespace {

constexpr const char* kBaselineChangedBanner =
    "This Baseline changed since you opened it. Reload it and try again.";

// The edit form's hidden `expected_updated_at` field. The edit save requires it: absent, or not a
// plain non-negative decimal integer that fits an int64, the save is refused (`absent` /
// `malformed`) and the form is rendered again with a fresh token. The value is never echoed.
struct FormVersionToken {
    std::optional<std::int64_t> value;
    bool absent{false};
    bool malformed{false};
};

FormVersionToken parse_form_version_token(const httplib::Request& req) {
    FormVersionToken t;
    if (!req.has_param("expected_updated_at")) {
        t.absent = true;
        return t;
    }
    const std::string v = req.get_param_value("expected_updated_at");
    std::int64_t n = 0;
    const auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), n);
    if (v.empty() || ec != std::errc{} || end != v.data() + v.size() || n < 0 ||
        !std::ranges::all_of(v, [](char c) { return c >= '0' && c <= '9'; }))
        t.malformed = true;
    else
        t.value = n;
    return t;
}

// The dashboard form posts member Guards by NAME; the store keys membership on rule_id, so a name
// is resolved to its rule_id through the Guard store. An unknown name (free-typed, not from the
// datalist) is reported rather than silently dropped. With no open Guard store no name can be
// resolved, so a create that posted any name is refused, and so is every update (`replaces`): an
// update stores the resolved list as the Baseline's members, and without the store the edit form
// can show its member chips only as raw rule ids, which no name lookup can resolve, so the posted
// list cannot stand for the members. A Guard list that cannot be read from an open store is
// refused the same way: reading it as empty would report every posted name as unknown.
std::expected<std::vector<std::string>, std::string>
resolve_posted_guard_names(const httplib::Request& req, GuaranteedStateStore* store, bool replaces) {
    std::vector<std::string> member_ids;
    const size_t n = req.get_param_value_count("guards");
    std::optional<std::vector<GuaranteedStateRuleRow>> rules;
    if (store && store->is_open()) {
        if (auto read = store->list_rules())
            rules = std::move(*read);
    }
    if (!rules) {
        bool any_name = false;
        for (size_t i = 0; i < n && !any_name; ++i)
            any_name = !req.get_param_value("guards", i).empty();
        if (replaces || any_name)
            return std::unexpected(std::string("Guard store unavailable. Try again later."));
        return member_ids;
    }
    std::unordered_map<std::string, std::string> name_to_id;
    for (const auto& r : *rules)
        name_to_id.emplace(r.name, r.rule_id);
    std::string unknown;
    for (size_t i = 0; i < n; ++i) {
        const std::string gname = req.get_param_value("guards", i);
        if (gname.empty())
            continue;
        if (auto it = name_to_id.find(gname); it != name_to_id.end())
            member_ids.push_back(it->second);
        else
            unknown += (unknown.empty() ? "" : ", ") + gname;
    }
    if (!unknown.empty())
        return std::unexpected("Unknown Guard(s): " + unknown + ". Pick from the dropdown.");
    return member_ids;
}

// The shared Baseline operations' dependencies for a dashboard action. The dashboard has no
// attempt hook: its audit rows are written after the action, as they always were.
guardian::BaselineOpsDeps dashboard_baseline_ops(BaselineStore* baselines, GuaranteedStateStore* guards,
                                                 const GuardianRoutes::PushFn& push_fn,
                                                 yuzu::MetricsRegistry* metrics) {
    guardian::BaselineOpsDeps deps;
    deps.baselines = baselines;
    deps.guards = guards;
    deps.push_fn = push_fn;
    deps.lifecycle_result_fn =
        guardian::baseline_lifecycle_counter_hook(metrics, guardian::BaselineOpSurface::Dashboard);
    return deps;
}

// True when the request carries `acknowledge_empty_rule_set=true`, as a form field or a query
// parameter. Any other value, or none, is not an acknowledgement.
bool request_acknowledges_empty_rule_set(const httplib::Request& req) {
    return req.has_param("acknowledge_empty_rule_set") &&
           req.get_param_value("acknowledge_empty_rule_set") == "true";
}

// What a Baseline button adds to its confirmation text, and the query that carries the
// acknowledgement, when the operation will need one. The text is appended to the button's usual
// confirmation, which it leaves as it was (the Baseline buttons and the page quote it in an HTML
// attribute and a single-quoted script string, so it holds no quote of either kind, no
// apostrophe, no backslash and no line break; a unit test pins that on the rendered buttons).
constexpr const char* kAckQuery = "?acknowledge_empty_rule_set=true";
constexpr const char* kDeployAckConfirm =
    " No Guard in this Baseline can be armed by an agent (it has no members, they are all "
    "disabled, or they have no usable spec), so deploying it adds nothing and removes whatever "
    "it delivered before. Confirming acknowledges this.";
constexpr const char* kDeleteAckConfirm =
    " This Baseline is deployed: confirming also acknowledges that every Guard only this "
    "Baseline delivers stops being enforced on all in-scope agents.";

// Whether a Baseline's deploy button carries the acknowledgement: the Guard rows and the
// Baseline's members were both read (a read that failed leaves the button without it, and the
// operation decides and refuses with its own message) and none of the Baseline's members is a
// Guard an agent can arm. A successful read of an empty Guard store counts: it is a read, and the
// operation then needs the acknowledgement. The Baseline list and the Baseline page both decide
// through this one function.
bool baseline_deploy_needs_ack(
    bool guard_rows_read, bool members_read, const std::vector<std::string>& members,
    const std::unordered_map<std::string, GuaranteedStateRuleRow>& rule_by_id) {
    if (!guard_rows_read || !members_read)
        return false;
    for (const auto& m : members)
        if (const auto it = rule_by_id.find(m);
            it != rule_by_id.end() && guardian::baseline_member_is_armable(it->second))
            return false;
    return true;
}

// A deploy or a delete the shared operation refused for want of the acknowledgement (400), or
// because the Baseline changed after the operation read it (409), or for the dashboard's own
// MCP-tier refusal (403). The buttons that send the request are htmx (a swap that drops the body)
// or a fetch that shows a failed request's short body as a toast, so the answer is a short
// plain-text message with the same text as a toast trigger. Nothing was changed.
void refuse_missing_acknowledgement(httplib::Response& res, const std::string& message,
                                    int status = 400) {
    res.status = status;
    nlohmann::json toast;
    toast["showToast"] = {{"message", message}, {"level", "warning"}};
    res.set_header("HX-Trigger", toast.dump());
    res.set_content(message, "text/plain; charset=utf-8");
}

} // namespace

bool GuardianRoutes::deny_mcp_tier_baseline_lifecycle_(const httplib::Request& req,
                                                        httplib::Response& res,
                                                        const std::string& audit_action,
                                                        const std::string& target_id,
                                                        const char* verb,
                                                        const char* mcp_tool) const {
    const auto session = auth_fn_(req, res);
    if (!session)
        return true; // auth_fn_ already wrote 401/redirect; caller returns.
    if (!detail::is_mcp_tier_session(*session))
        return false;
    // The `denied` row first (a lost row is carried by Sec-Audit-Failed; the refusal stands, it
    // commits no mutation), then the toast the dashboard's other refusals use. Nothing has been
    // read from the Baseline store and nothing is pushed.
    (void)detail::emit_behavioral_audit(audit_fn_, req, res, audit_action, "denied",
                                        "GuaranteedState", target_id,
                                        detail::mcp_token_denial_audit_detail("dashboard",
                                                                              session->mcp_tier));
    refuse_missing_acknowledgement(
        res, std::string("MCP tokens cannot ") + verb + " a Guardian Baseline from the dashboard; "
                 "use the MCP tool " + mcp_tool + " instead",
        403);
    return true;
}

void GuardianRoutes::create_baseline_from_form(const httplib::Request& req,
                                               httplib::Response& res) {
    // Errors return 200 + the form re-rendered with an inline banner (htmx's
    // swap:false on 4xx would drop the body) — same convention as the guard form.
    auto fail = [this, &res](const std::string& msg) {
        std::vector<std::string> names;
        if (store_ && store_->is_open())
            for (const auto& r : store_->list_rules().value_or(std::vector<GuaranteedStateRuleRow>{}))
                names.push_back(r.name);
        const std::string banner = "<div class=\"gs-error-banner gs-banner err\">" +
                                   html_escape(msg) + "</div>";
        res.status = 200;
        // render_baseline_form has no error slot; prepend the banner to its body.
        res.set_content(banner + guardian::render_baseline_form(names),
                        "text/html; charset=utf-8");
    };

    auto get = [&](const std::string& k) -> std::string {
        return req.has_param(k) ? req.get_param_value(k) : std::string{};
    };
    // The order of the checks is the shared operation's: store, name, member names, then the
    // acting session, then the writes.
    auto deps = dashboard_baseline_ops(baseline_store_, store_, push_fn_, metrics_);
    deps.resolve_members = [&] { return resolve_posted_guard_names(req, store_, false); };
    // The session is resolved lazily, once the reads and checks are done; a gone credential means
    // nothing is created (the gate has written its 401).
    deps.actor_fn = [&]() -> std::optional<std::string> {
        const auto session = auth_fn_(req, res);
        if (!session)
            return std::nullopt;
        return session->username;
    };
    guardian::BaselineWriteInput input;
    input.name = get("name");
    input.description = get("description");
    const auto op = guardian::create_baseline(deps, input);
    switch (op.status) {
    case guardian::BaselineOpStatus::Ok:
        break;
    case guardian::BaselineOpStatus::StoreUnavailable:
    case guardian::BaselineOpStatus::Invalid:
        return fail(op.error);
    case guardian::BaselineOpStatus::ActorUnavailable:
        return; // as the Guard create: nothing is created
    case guardian::BaselineOpStatus::OutcomeUnconfirmed:
        return fail("Create failed: the outcome is not confirmed. Check the Baselines list to see "
                    "whether it was created before trying again.");
    // The dashboard attaches no attempt hook and no precondition, so the last three cannot occur
    // here; they are named so a new status is a compile error rather than a silent fall-through.
    case guardian::BaselineOpStatus::Conflict:
    case guardian::BaselineOpStatus::StoreFailure:
    case guardian::BaselineOpStatus::ReadDegraded:
    case guardian::BaselineOpStatus::MemberReadDegraded:
    case guardian::BaselineOpStatus::NotFound:
    case guardian::BaselineOpStatus::AuditRefused:
    case guardian::BaselineOpStatus::PreconditionFailed:
    case guardian::BaselineOpStatus::PreconditionRequired:
    case guardian::BaselineOpStatus::EmptyRuleSetNotAcknowledged:
    case guardian::BaselineOpStatus::MemberSetChanged:
    case guardian::BaselineOpStatus::ApprovalNowRequired:
        return fail("Create failed: " + std::string(strip_conflict_prefix(op.error)));
    }
    // The stored name is the trimmed one: the audit row and the card say what was stored.
    const std::string& name = op.name;
    const std::string id = op.baseline_id;
    const size_t member_count = op.member_count;

    (void)detail::emit_behavioral_audit(
        audit_fn_, req, res, "guaranteed_state.baseline.create", "success", "GuaranteedState", id,
        name + " (members=" + std::to_string(member_count) + ", draft)");

    // Success: confirmation card in the modal + out-of-band refresh of the
    // baselines list + a toast (the dashboard's HX-Trigger convention).
    res.set_header("HX-Trigger", R"({"showToast":{"message":"Baseline created","level":"success"}})");
    std::string html =
        "<div class=\"gs-modal-card\">"
        "<div class=\"gs-modal-header\"><h3>Baseline created</h3>"
        "<button type=\"button\" class=\"gs-modal-close\" onclick=\"guardianCloseModal()\" "
        "aria-label=\"Close\">&times;</button></div>"
        "<div class=\"gs-modal-body\"><div class=\"kv\">"
        "<div class=\"k\">Name</div><div>" + html_escape(name) + "</div>"
        "<div class=\"k\">Member Guards</div><div>" + std::to_string(member_count) + "</div>"
        "<div class=\"k\">Lifecycle</div><div>draft</div></div>"
        "<div class=\"mock-note\">Created as a draft. Assign it to management groups and deploy it "
        "from the Baseline's detail panel.</div></div>"
        "<div class=\"gs-modal-footer\">"
        "<button type=\"button\" class=\"btn btn-secondary\" "
        "hx-get=\"/fragments/guardian/baseline-form\" hx-target=\"#guardian-modal-content\" "
        "hx-swap=\"innerHTML\">Create another</button>"
        "<button type=\"button\" class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">"
        "Close</button></div></div>"
        "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" +
        render_baselines_fragment() + "</div>";
    res.set_content(html, "text/html; charset=utf-8");
}

void GuardianRoutes::deploy_baseline(const httplib::Request& req, httplib::Response& res,
                                     const std::string& baseline_id) {
    // Errors render inside the modal (the action buttons target #guardian-modal-content).
    auto panel = [](const std::string& msg) {
        return "<div class=\"gs-modal-card\"><div class=\"gs-modal-body\"><div class=\"empty-state\">" +
               msg + "</div></div><div class=\"gs-modal-footer\"><button type=\"button\" "
               "class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">Close</button></div></div>";
    };
    auto deps = dashboard_baseline_ops(baseline_store_, store_, push_fn_, metrics_);
    // The acting session is resolved after the reads and before the write; a gone credential
    // means nothing is deployed (the gate has written its 401).
    deps.actor_fn = [&]() -> std::optional<std::string> {
        const auto session = auth_fn_(req, res);
        if (!session)
            return std::nullopt;
        return session->username;
    };
    // The empty-rule-set acknowledgement rides on the request as the form field or query
    // parameter `acknowledge_empty_rule_set=true`. The Baseline row and page render it into the
    // button's URL only together with the confirmation text that says what it acknowledges.
    guardian::BaselineLifecycleInput input;
    input.acknowledge_empty_rule_set = request_acknowledges_empty_rule_set(req);
    const auto op = guardian::deploy_baseline(deps, baseline_id, input);
    switch (op.status) {
    case guardian::BaselineOpStatus::Ok:
        break;
    case guardian::BaselineOpStatus::EmptyRuleSetNotAcknowledged:
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, "guaranteed_state.baseline.deploy", "denied", "GuaranteedState",
            baseline_id,
            "empty rule set not acknowledged rules=" + guardian::baseline_rules_figure(op) +
                " members=" + std::to_string(op.member_count) +
                " effective=" + std::to_string(op.effective_rules));
        refuse_missing_acknowledgement(
            res, "Deploy refused: none of this Baseline's Guards can be armed by an agent. "
                 "Reload the page, then confirm the deploy again.");
        return;
    case guardian::BaselineOpStatus::PreconditionFailed:
        // The write compares the version token of the row the deploy read, so a Baseline that
        // changed after that read is refused and nothing is deployed.
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "denied", "GuaranteedState", baseline_id,
                                            "baseline changed since it was read");
        refuse_missing_acknowledgement(
            res, "Deploy refused: the Baseline changed while the deploy was being prepared. "
                 "Nothing was deployed. Reload the page, review the Baseline, then deploy again.",
            409);
        return;
    case guardian::BaselineOpStatus::StoreUnavailable:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "denied", "GuaranteedState", baseline_id,
                                            "baseline store unavailable");
        res.set_content(panel("Baseline store unavailable."), "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::ReadDegraded:
        // A transient store fault is not a missing Baseline (governance UP-3 finding): a
        // pool-lease timeout must not be misreported as "Baseline not found" and audit-logged
        // "denied" for a baseline that still exists.
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "degraded", "GuaranteedState", baseline_id,
                                            "baseline read degraded");
        res.set_content(
            panel("Deploy failed: baseline store degraded, could not read the baseline. Retry."),
            "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::NotFound:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "denied", "GuaranteedState", baseline_id,
                                            "no such baseline");
        res.set_content(panel("Baseline not found."), "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::MemberReadDegraded:
        // The member set about to be snapshotted could not be read: abort rather than persist an
        // empty enforced set (ADR-0055).
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "degraded", "GuaranteedState", baseline_id,
                                            "member read degraded: " + op.error);
        res.set_content(panel("Deploy failed: baseline store degraded, could not read the "
                              "current member set. Retry."),
                        "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::ActorUnavailable:
        return; // 401 written: the gate's credential is gone, so nothing is deployed
    case guardian::BaselineOpStatus::OutcomeUnconfirmed:
        // The connection was lost after the write was sent, so the Baseline may or may not be
        // deployed. The row says so with the same detail the REST and MCP twins write.
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, "guaranteed_state.baseline.deploy", "failure", "GuaranteedState",
            baseline_id,
            guardian::baseline_lifecycle_failure(
                guardian::BaselineSurface::Rest, guardian::BaselineLifecycleAction::Deploy,
                baseline_id, op)
                .value_or(guardian::BaselineFailure{})
                .audit_detail);
        res.set_content(panel("The outcome of the deploy is not confirmed: the connection was lost "
                              "after the change was sent. Read the Baseline before repeating."),
                        "text/html; charset=utf-8");
        return;
    // The dashboard attaches no attempt hook, sends no version token and has no input to refuse or
    // collide, so the statuses after StoreFailure cannot occur here; they are named so a new
    // status is a compile error rather than a silent fall-through.
    case guardian::BaselineOpStatus::StoreFailure:
    case guardian::BaselineOpStatus::Invalid:
    case guardian::BaselineOpStatus::Conflict:
    case guardian::BaselineOpStatus::AuditRefused:
    case guardian::BaselineOpStatus::PreconditionRequired:
    case guardian::BaselineOpStatus::MemberSetChanged:
    case guardian::BaselineOpStatus::ApprovalNowRequired:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                            "failure", "GuaranteedState", baseline_id,
                                            "update failed: " + op.error);
        res.set_content(panel("Deploy failed: " + html_escape(op.error)), "text/html; charset=utf-8");
        return;
    }
    const int pushed = op.push_result;

    // Gate 2 LOW2: -2 is "a store read degraded" (a rule, deployed-set, tag, property or
    // group-membership read; distinct from -1 "not wired / other push failure"). The Baseline IS
    // persisted, and reconcile converges once the store heals only when the policy generation was
    // raised: when the raise failed (`generation_bump_failed`) an agent that was offline is not
    // told until it is, so that case is answered first, whatever the push did. The operator/SIEM
    // must not be told "deployed" when the fan-out was refused. Branch the audit result + toast
    // on those cases. The row's text is the shared helper's, so every surface words a deploy the
    // same way.
    const bool degraded = (pushed == -2);
    const auto closing = guardian::baseline_deploy_audit(op);
    (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.deploy",
                                        closing.result, "GuaranteedState", baseline_id,
                                        closing.detail);

    if (op.generation_bump_failed)
        res.set_header(
            "HX-Trigger",
            R"json({"showToast":{"message":"Baseline deployed, but the policy generation was not raised: agents that were offline are not told until it is raised. See When a deploy or delete does not finish in the Guaranteed State manual.","level":"warning"}})json");
    else if (degraded)
        res.set_header(
            "HX-Trigger",
            R"json({"showToast":{"message":"Baseline saved; fleet fan-out deferred - a store read degraded, reconcile will converge","level":"warning"}})json");
    else if (pushed == -1)
        res.set_header(
            "HX-Trigger",
            R"json({"showToast":{"message":"Baseline saved; fleet fan-out not sent - push not wired or failed","level":"warning"}})json");
    else
        res.set_header("HX-Trigger",
                       R"({"showToast":{"message":"Baseline deployed","level":"success"}})");
    // Detail is a full page now (/guardian/baseline/<id>) — there is no modal to
    // re-render. Just refresh both lists out-of-band (the baseline lifecycle badge
    // and the guards' "Deployed:" links both change on deploy). The Baselines-list
    // Deploy button uses hx-swap="none"; the page's Re-deploy reloads.
    std::string html = "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" +
                       render_baselines_fragment() + "</div>"
                       "<div id=\"guardian-guards\" hx-swap-oob=\"innerHTML\">" +
                       render_guards_fragment() + "</div>";
    res.set_content(html, "text/html; charset=utf-8");
}

void GuardianRoutes::update_baseline_from_form(const httplib::Request& req, httplib::Response& res,
                                               const std::string& baseline_id) {
    // Re-render the edit form (pre-filled from the store's current state) with an
    // inline banner on error — htmx won't swap a 4xx body.
    auto fail = [this, &res, &baseline_id](const std::string& msg) {
        const std::string banner = "<div class=\"gs-error-banner gs-banner err\">" +
                                   html_escape(msg) + "</div>";
        res.status = 200;
        res.set_content(banner + render_baseline_edit_form_fragment(baseline_id),
                        "text/html; charset=utf-8");
    };

    auto get = [&](const std::string& k) -> std::string {
        return req.has_param(k) ? req.get_param_value(k) : std::string{};
    };
    // The save replaces the member list, so it needs the version token the form was built from and
    // applies only if the Baseline still carries it. A form without the field, or with a malformed
    // one, writes nothing and gets the form again with a fresh token. The shared operation checks
    // the token again before the write and inside it.
    const auto token = parse_form_version_token(req);
    if (token.absent || token.malformed)
        return fail(kBaselineChangedBanner);

    // The shared operation reads the Baseline first, then checks the name, resolves the posted
    // Guard names and resolves the acting session; it then writes the rename only (the name and
    // the updater: lifecycle, the deploy stamps and the snapshot stay as they are, and the
    // description is left alone because the form has no description field) and replaces the
    // members (a form with no `guards` field clears them).
    auto deps = dashboard_baseline_ops(baseline_store_, store_, push_fn_, metrics_);
    deps.resolve_members = [&] { return resolve_posted_guard_names(req, store_, true); };
    deps.actor_fn = [&]() -> std::optional<std::string> {
        const auto session = auth_fn_(req, res);
        if (!session)
            return std::nullopt;
        return session->username;
    };
    guardian::BaselineWriteInput input;
    input.name = get("name");
    input.expected_updated_at = token.value;
    const auto op = guardian::update_baseline(deps, baseline_id, input);
    switch (op.status) {
    case guardian::BaselineOpStatus::Ok:
        break;
    case guardian::BaselineOpStatus::StoreUnavailable:
    case guardian::BaselineOpStatus::Invalid:
        return fail(op.error);
    case guardian::BaselineOpStatus::NotFound:
    case guardian::BaselineOpStatus::ReadDegraded:
        return fail("Baseline not found."); // the form does not tell a store fault from a miss
    case guardian::BaselineOpStatus::ActorUnavailable:
        return; // as the Guard create: nothing is saved
    case guardian::BaselineOpStatus::StoreFailure:
        // The row was removed between the read and the write: say so as the lookup above does.
        if (op.error.starts_with(kBaselineRowGonePrefix))
            return fail("Baseline not found.");
        return fail("Save failed: " + std::string(strip_conflict_prefix(op.error)));
    case guardian::BaselineOpStatus::OutcomeUnconfirmed:
        return fail("Save failed: the outcome is not confirmed. Reload the Baseline to see "
                    "whether the change was stored before saving again.");
    case guardian::BaselineOpStatus::Conflict:
        return fail("Save failed: " + std::string(strip_conflict_prefix(op.error)));
    case guardian::BaselineOpStatus::PreconditionFailed:
        return fail(kBaselineChangedBanner); // the stale form is replaced by a fresh one
    // The dashboard attaches no attempt hook, and an update is one transaction (it never leaves
    // the row written without its members), so the last three cannot occur here; they are named
    // so a new status is a compile error.
    case guardian::BaselineOpStatus::MemberReadDegraded:
    case guardian::BaselineOpStatus::AuditRefused:
    case guardian::BaselineOpStatus::PreconditionRequired:
    case guardian::BaselineOpStatus::EmptyRuleSetNotAcknowledged:
    case guardian::BaselineOpStatus::MemberSetChanged:
    case guardian::BaselineOpStatus::ApprovalNowRequired:
        return fail("Save failed: " + std::string(strip_conflict_prefix(op.error)));
    }

    const size_t member_count = op.member_count;
    const bool deployed = op.was_deployed;
    (void)detail::emit_behavioral_audit(
        audit_fn_, req, res, "guaranteed_state.baseline.update", "success", "GuaranteedState",
        baseline_id, op.name + " (members=" + std::to_string(member_count) + ")");

    // Member edits to a DEPLOYED baseline only reach agents on the next Re-deploy
    // (no generation bump here — the deferred Q-A behaviour). Nudge the operator.
    // The edit form lives in a modal; on save, close it (guardianModalClose) — the
    // detail itself is a full page now, not a modal — and refresh both lists OOB
    // (member edits can change which guards show as deployed-under this baseline).
    const std::string toast =
        deployed
            ? R"({"guardianModalClose":true,"showToast":{"message":"Saved — Re-deploy to apply to agents","level":"warning"}})"
            : R"({"guardianModalClose":true,"showToast":{"message":"Baseline saved","level":"success"}})";
    res.set_header("HX-Trigger", toast);
    std::string html = "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" +
                       render_baselines_fragment() + "</div>"
                       "<div id=\"guardian-guards\" hx-swap-oob=\"innerHTML\">" +
                       render_guards_fragment() + "</div>";
    res.set_content(html, "text/html; charset=utf-8");
}

void GuardianRoutes::delete_baseline_action(const httplib::Request& req, httplib::Response& res,
                                            const std::string& baseline_id) {
    // Errors render inside the modal (the Delete button targets #guardian-modal-content).
    auto panel = [](const std::string& msg) {
        return "<div class=\"gs-modal-card\"><div class=\"gs-modal-body\"><div class=\"empty-state\">" +
               msg + "</div></div><div class=\"gs-modal-footer\"><button type=\"button\" "
               "class=\"btn btn-secondary\" onclick=\"guardianCloseModal()\">Close</button></div></div>";
    };
    // No actor hook: delete never resolves the session here. Deleting a DEPLOYED Baseline needs
    // `acknowledge_empty_rule_set=true`, which the Baseline page renders into the button's URL
    // together with the confirmation text that says what it acknowledges.
    guardian::BaselineLifecycleInput input;
    input.acknowledge_empty_rule_set = request_acknowledges_empty_rule_set(req);
    const auto op = guardian::delete_baseline(
        dashboard_baseline_ops(baseline_store_, store_, push_fn_, metrics_), baseline_id, input);
    switch (op.status) {
    case guardian::BaselineOpStatus::Ok:
        break;
    case guardian::BaselineOpStatus::EmptyRuleSetNotAcknowledged:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "denied", "GuaranteedState", baseline_id,
                                            "deployed baseline delete not acknowledged");
        refuse_missing_acknowledgement(
            res, "Delete refused: the Baseline is deployed. Reload the page, then confirm the "
                 "delete again.");
        return;
    case guardian::BaselineOpStatus::PreconditionFailed:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "denied", "GuaranteedState", baseline_id,
                                            "baseline changed since it was read");
        refuse_missing_acknowledgement(
            res, "Delete refused: the Baseline changed while the delete was being prepared. "
                 "Nothing was deleted. Reload the page, review the Baseline, then delete again.",
            409);
        return;
    case guardian::BaselineOpStatus::StoreUnavailable:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "denied", "GuaranteedState", baseline_id,
                                            "baseline store unavailable");
        res.set_content(panel("Baseline store unavailable."), "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::ReadDegraded:
        // A transient store fault is not a missing Baseline: it is answered and audited as the
        // deploy action above answers it, and nothing was deleted.
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "degraded", "GuaranteedState", baseline_id,
                                            "baseline read degraded");
        res.set_content(
            panel("Delete failed: baseline store degraded, could not read the baseline. Retry."),
            "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::NotFound:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "denied", "GuaranteedState", baseline_id,
                                            "no such baseline");
        res.set_content(panel("Baseline not found."), "text/html; charset=utf-8");
        return;
    case guardian::BaselineOpStatus::OutcomeUnconfirmed:
        // The connection was lost after the delete was sent, so the Baseline may or may not be
        // gone. The row says so with the same detail the REST and MCP twins write.
        (void)detail::emit_behavioral_audit(
            audit_fn_, req, res, "guaranteed_state.baseline.delete", "failure", "GuaranteedState",
            baseline_id,
            guardian::baseline_lifecycle_failure(
                guardian::BaselineSurface::Rest, guardian::BaselineLifecycleAction::Delete,
                baseline_id, op)
                .value_or(guardian::BaselineFailure{})
                .audit_detail);
        res.set_content(panel("The outcome of the delete is not confirmed: the connection was lost "
                              "after the change was sent. Read the Baseline before repeating."),
                        "text/html; charset=utf-8");
        return;
    // A delete reads one row and takes no input, no attempt hook and no actor: the statuses after
    // StoreFailure cannot occur here; they are named so a new status is a compile error.
    case guardian::BaselineOpStatus::StoreFailure:
    case guardian::BaselineOpStatus::MemberReadDegraded:
    case guardian::BaselineOpStatus::Invalid:
    case guardian::BaselineOpStatus::Conflict:
    case guardian::BaselineOpStatus::ActorUnavailable:
    case guardian::BaselineOpStatus::AuditRefused:
    case guardian::BaselineOpStatus::PreconditionRequired:
    case guardian::BaselineOpStatus::MemberSetChanged:
    case guardian::BaselineOpStatus::ApprovalNowRequired:
        (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                            "failure", "GuaranteedState", baseline_id,
                                            "delete failed: " + op.error);
        res.set_content(panel("Delete failed: " + html_escape(op.error)), "text/html; charset=utf-8");
        return;
    }
    const bool was_deployed = op.was_deployed;
    const int pushed = op.push_result;
    // -2 is "a store read degraded": the Baseline IS deleted, and reconcile converges once the
    // store heals only when the policy generation was raised (`generation_bump_failed` is
    // answered first, below), but the audit row must not claim a reconciled fleet (mirrors the
    // deploy action above). -1 (push not wired or failed)
    // is a different outcome: the Baseline is deleted either way, so the audit result
    // stays "success", but the detail and toast say the fleet was not re-converged. The row's
    // text is the shared helper's, so every surface words a delete the same way.
    const bool degraded = was_deployed && pushed == -2;
    const bool not_pushed = was_deployed && pushed == -1;
    const auto closing = guardian::baseline_delete_audit(op);
    (void)detail::emit_behavioral_audit(audit_fn_, req, res, "guaranteed_state.baseline.delete",
                                        closing.result, "GuaranteedState", baseline_id,
                                        closing.detail);

    // Close the modal (its subject is gone) and refresh both lists out-of-band.
    // No main-target content → htmx clears #guardian-modal-content; guardianModalClose
    // then hides the overlay.
    if (op.generation_bump_failed)
        res.set_header(
            "HX-Trigger",
            R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted, but the policy generation was not raised: agents that were offline are not told until it is raised. See When a deploy or delete does not finish in the Guaranteed State manual.","level":"warning"}})json");
    else if (degraded)
        res.set_header(
            "HX-Trigger",
            R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted; fleet fan-out deferred - a store read degraded, reconcile will converge","level":"warning"}})json");
    else if (not_pushed)
        res.set_header(
            "HX-Trigger",
            R"json({"guardianModalClose":true,"showToast":{"message":"Baseline deleted; the fleet push did not run, so agents were not re-converged","level":"warning"}})json");
    else
        res.set_header("HX-Trigger",
                       R"({"guardianModalClose":true,"showToast":{"message":"Baseline deleted","level":"success"}})");
    std::string html = "<div id=\"guardian-baselines\" hx-swap-oob=\"innerHTML\">" +
                       render_baselines_fragment() + "</div>"
                       "<div id=\"guardian-guards\" hx-swap-oob=\"innerHTML\">" +
                       render_guards_fragment() + "</div>";
    res.set_content(html, "text/html; charset=utf-8");
}

std::string GuardianRoutes::render_events_fragment(const std::string& type_filter,
                                                   const std::string& severity_filter) const {
    (void)severity_filter;
    // A missing/closed store is its own state, never "no drift events yet".
    // query_events() returns an empty vector on a degraded read (its seam keeps
    // the plain vector signature, #2659), so a degrade there is not separable
    // from an empty log; the store-open check is the distinction available.
    // Deliberately no capability probe here: this fragment is polled every 5 s.
    if (!store_ || !store_->is_open())
        return empty_state("Guardian store unavailable", "Check server /healthz.");

    std::string html = "<div class=\"event-list\">";

    // Resolve rule_id -> human Guard name (events store the id) so rows read, and
    // the client-side search filters, by the name the operator knows.
    std::unordered_map<std::string, std::string> rule_name;
    for (const auto& r : store_->list_rules().value_or(std::vector<GuaranteedStateRuleRow>{}))
        rule_name[r.rule_id] = r.name;
    GuaranteedStateEventQuery q;
    q.limit = 20;
    bool any = false;
    for (const auto& e : store_->query_events(q)) {
        if (!type_filter.empty() && type_filter != e.event_type) continue;
        any = true;
        auto it = rule_name.find(e.rule_id);
        const std::string gname =
            (it != rule_name.end() && !it->second.empty()) ? it->second : e.rule_id;
        html += "<div class=\"event-item\"><div class=\"event-top\">"
                "<span class=\"event-time\">" + html_escape(e.timestamp) + "</span>"
                "<span class=\"event-type " + event_type_class(e.event_type) + "\">" +
                html_escape(e.event_type) + "</span></div>"
                "<div class=\"event-detail\"><strong>" + html_escape(gname) +
                "</strong> on <strong>" + html_escape(e.agent_id) + "</strong></div></div>";
    }
    if (!any)
        html += empty_state("No drift events yet",
                            "Drift detections and remediations from your Guards will appear here.");
    html += "</div>";
    return html;
}

std::string GuardianRoutes::render_baselines_fragment() const {
    if (!baseline_store_ || !baseline_store_->is_open())
        return empty_state("Baseline store unavailable",
                           "The Baseline backend is not initialised. Check server /healthz.");

    auto baselines = baseline_store_->list_baselines();
    if (baselines.empty())
        return empty_state("No Baselines yet",
                           "A Baseline is a deployable collection of Guards, targeted at "
                           "management groups. Create one to start deploying Guards to your fleet.");

    // The Guard rows, read once, tell which Baselines hold no member an agent can arm: deploying
    // one needs the acknowledgement, and its button says so. A rule read that fails leaves every
    // button without it (the operation then decides, and refuses with its own message).
    std::unordered_map<std::string, GuaranteedStateRuleRow> rule_rows;
    bool rule_rows_ok = false;
    if (store_ && store_->is_open()) {
        if (auto listed = store_->list_rules()) {
            for (auto& r : *listed) {
                const std::string id = r.rule_id;
                rule_rows.emplace(id, std::move(r));
            }
            rule_rows_ok = true;
        } else {
            spdlog::warn("guardian baseline list: the Guard rows could not be read ({}); the "
                         "deploy buttons carry no acknowledgement",
                         ::yuzu::log_key_token(listed.error()));
        }
    }

    std::string html;
    // A member read that fails is counted, and the render logs it once with the first error: a
    // store fault that hits every read would otherwise write one line per Baseline.
    std::size_t member_read_faults = 0;
    std::string first_member_read_error;
    for (const auto& b : baselines) {
        const bool deployed = b.lifecycle == kBaselineDeployed;
        // ORDER BY rule_id. A member read that degraded shows no members and carries no
        // acknowledgement: an empty list from a failed read must not read as "no armable member".
        auto checked_members = baseline_store_->get_members_checked(b.baseline_id);
        const bool members_ok = checked_members.has_value();
        if (!members_ok) {
            if (member_read_faults++ == 0)
                first_member_read_error = ::yuzu::log_key_token(checked_members.error());
        }
        const std::vector<std::string> live_members =
            members_ok ? std::move(*checked_members) : std::vector<std::string>{};
        const bool deploy_needs_ack =
            baseline_deploy_needs_ack(rule_rows_ok, members_ok, live_members, rule_rows);
        const auto assign = baseline_store_->get_assignment(b.baseline_id);
        const auto summary = build_baseline_summary(
            baseline_record_from_store(b), live_members,
            baseline_split_assignment(baseline_group_refs_from_store(assign)));
        // A member list that could not be read says nothing about drift: the empty list stands in
        // for it, so the marker and the member count are withheld and the card says so.
        const bool drifted = members_ok && summary.drifted;
        const std::size_t members = summary.member_count;
        const std::size_t inc = summary.include_group_count;
        const std::size_t exc = summary.exclude_group_count;
        const std::string rid = html_escape(b.baseline_id);
        const std::string target =
            assign.empty() ? std::string("No management groups assigned")
                           : (std::to_string(inc) + " included &middot; " + std::to_string(exc) +
                              " excluded group(s)");
        // A deployed Baseline whose members changed since last deploy gets an amber
        // "changes pending" marker beside the lifecycle badge.
        const std::string pending =
            drifted ? "<span title=\"Member Guards changed since last deploy — Re-deploy to apply\" "
                      "class=\"baseline-pending\">changes pending</span>"
                    : "";
        html += "<div class=\"baseline-card\">"
                "<div class=\"baseline-top\">"
                "<a class=\"baseline-name\" href=\"/guardian/baseline/" + rid + "\">" + html_escape(b.name) +
                "</a>"
                "<span class=\"baseline-state lifecycle-" + std::string(deployed ? "deployed" : "draft") +
                "\">" +
                (deployed ? "&#9679; deployed" : "&#9675; draft") + "</span>" + pending +
                "</div>"
                "<div class=\"baseline-scope\">" + target + "</div>"
                "<div class=\"guard-meta\">"
                + std::string(members_ok ? "<span>" + std::to_string(members) + " Guards</span>"
                                         : "<span class=\"baseline-members-unreadable\" "
                                           "title=\"The members could not be read. Reload to "
                                           "try again.\">members unreadable</span>") +
                "<span class=\"gs-push gs-row-acts\">"
                // Edit opens the authoring form (a modal); Deploy posts and lets the
                // handler's out-of-band response refresh both lists in place (hx-swap
                // none) — no detail modal. The name links to the full Baseline page.
                "<button class=\"btn btn-secondary btn-sm\" onclick=\"guardianOpenModal()\" "
                "hx-get=\"/fragments/guardian/baseline/" + rid + "/edit\" "
                "hx-target=\"#guardian-modal-content\" hx-swap=\"innerHTML\">Edit</button>"
                "<button class=\"btn btn-secondary btn-sm\" "
                "hx-post=\"/fragments/guardian/baseline/" + rid + "/deploy" +
                std::string(deploy_needs_ack ? kAckQuery : "") + "\" hx-swap=\"none\" "
                "hx-confirm=\"" + std::string(deployed ? "Re-deploy" : "Deploy") +
                " this Baseline? This changes what every in-scope agent enforces: the fleet "
                "enforces the union of all deployed Baselines." +
                std::string(deploy_needs_ack ? kDeployAckConfirm : "") + "\">" +
                (deployed ? "Re-deploy" : "Deploy") + "</button></span>"
                "</div></div>";
    }
    if (member_read_faults > 0)
        spdlog::warn("guardian baseline list: the members of {} of {} Baselines could not be read "
                     "(first error: {}); their cards say so and their deploy buttons carry no "
                     "acknowledgement",
                     member_read_faults, baselines.size(), first_member_read_error);
    return html;
}

// ── Full-page detail renderers ───────────────────────────────────────────────
// Page-shaped (non-modal) content for /guardian/baseline/<id> and
// /guardian/guard/<id> — the Guard and Baseline read views. (These replaced the
// old detail modals, which were retired once every entry point linked to a page.)
// Reuse the store rollups (compliance, activity, baseline membership) laid out as
// a stats-forward page (compliance hero + tiles + filterable table). The shell
// (guardian_page_ui.cpp) provides the nav chrome + .gp-* component CSS.

std::string GuardianRoutes::render_baseline_page_fragment(const std::string& baseline_id) const {
    auto stub = [](const std::string& msg) {
        return "<a class=\"gp-back\" href=\"/guardian\">&larr; All baselines</a>"
               "<div class=\"gp-placeholder\"><b>" + msg + "</b></div>";
    };
    if (!baseline_store_ || !baseline_store_->is_open())
        return stub("Baseline store unavailable");
    auto b = baseline_store_->get_baseline(baseline_id);
    if (!b)
        return stub("Baseline not found");

    const bool deployed = b->lifecycle == kBaselineDeployed;
    // A member read that degraded shows no members and carries no deploy acknowledgement.
    auto checked_members = baseline_store_->get_members_checked(baseline_id);
    const bool members_read = checked_members.has_value();
    if (!members_read)
        spdlog::warn("guardian baseline page: the members could not be read ({}); the deploy "
                     "button carries no acknowledgement",
                     ::yuzu::log_key_token(checked_members.error()));
    const std::vector<std::string> members =
        members_read ? std::move(*checked_members) : std::vector<std::string>{};
    const auto assign = baseline_store_->get_assignment(baseline_id);
    const std::string bid = html_escape(b->baseline_id);

    // 7-day activity (detection/remediation sums + per-member last activity).
    const std::string since = format_iso_utc(now_epoch_seconds() - 7 * 86400);
    const auto activity =
        (store_ && store_->is_open()) ? store_->rule_activity(since) : std::vector<GuardianRuleActivity>{};
    std::unordered_map<std::string, const GuardianRuleActivity*> act;
    for (const auto& a : activity) act[a.rule_id] = &a;

    // Per-member compliance rollup (same status-table source as the overview).
    // online_os also carries each agent's platform so a member guard targeting a
    // platform it can't arm THIS guard type on (guardian::
    // guardian_guard_supported_on_platform) folds into a "not implemented" count,
    // never compliant, unless the pair already has a real status row (#4252).
    const std::unordered_map<std::string, std::string> online_os =
        agents_json_fn_ ? parse_online_agent_os(agents_json_fn_())
                        : std::unordered_map<std::string, std::string>{};
    std::unordered_set<std::string> online;
    online.reserve(online_os.size());
    for (const auto& [aid, aos] : online_os) online.insert(aid);
    // ADR-0038 fix (governance finding SEC-2, ledger
    // governance.d/4037-guardian-read-twins.*.jsonl): a degraded read now
    // returns the same "store degraded" placeholder the top-of-function
    // guards already use, instead of folding to an empty rollup via
    // value_or and rendering every member as compliance-blank —
    // indistinguishable from a baseline with no reported status at all.
    // `!store_->is_open()` (store never wired) is a SEPARATE, pre-existing,
    // deliberately unchanged case — this page still renders Baseline
    // metadata with an empty rollup when GuaranteedStateStore isn't wired.
    std::unordered_map<std::string, StateRollup> by_rule;
    // Pairs that already own a REAL status row — the #4252 exclusion index (see
    // has_real_status below), built from the SAME statuses read as by_rule, never
    // a second store query.
    std::unordered_set<PairStatusKey, PairStatusKeyHash> real_status_pairs;
    if (store_ && store_->is_open()) {
        auto statuses = store_->agent_rule_statuses();
        if (!statuses)
            return stub("Guardian store degraded");
        by_rule = rollup_by_rule(*statuses, online);
        real_status_pairs = status_pair_index(*statuses);
    }

    // One list_rules() into a rid->row map (reused for enforcement_mode + os_target +
    // the member labels below) so the page does not issue a get_rule() per member.
    // A degraded read (ADR-0038) renders this baseline page with unresolved member labels
    // (falls back to rule_id below), never a hard failure of the page, and is logged.
    std::unordered_map<std::string, GuaranteedStateRuleRow> rule_by_id;
    bool guard_rows_read = false;
    if (store_ && store_->is_open()) {
        if (auto listed = store_->list_rules()) {
            for (auto& r : *listed) {
                const std::string id = r.rule_id;
                rule_by_id.emplace(id, std::move(r));
            }
            guard_rows_read = true;
        } else {
            spdlog::warn("guardian baseline page: the Guard rows could not be read ({})",
                         ::yuzu::log_key_token(listed.error()));
        }
    }
    // Rules delivered by at least one DEPLOYED Baseline — the not-implemented count is
    // gated on this (the same deployment gate as the fleet census), so a draft member
    // never inflates the chip and this page can never disagree with the By-Baseline row.
    std::unordered_set<std::string> deployed_rules;
    if (baseline_store_ && baseline_store_->is_open())
        for (const auto& db : baseline_store_->list_deployed_baselines())
            for (const auto& mid : baseline_store_->get_members(db.baseline_id))
                deployed_rules.insert(mid);

    StateRollup total;
    int64_t det = 0, rem = 0, fail = 0;
    int guards_drifting = 0, guards_ok = 0, enforce_members = 0;
    for (const auto& rid : members) {
        if (auto it = by_rule.find(rid); it != by_rule.end()) {
            total.ok += it->second.ok; total.drift += it->second.drift;
            total.err += it->second.err; total.unk += it->second.unk;
            total.uncertain += it->second.uncertain;
            if (it->second.drift > 0 || it->second.err > 0) ++guards_drifting;
            else if (it->second.ok > 0) ++guards_ok;
        }
        if (auto it = act.find(rid); it != act.end()) {
            det += it->second->detected; rem += it->second->remediated; fail += it->second->failed;
        }
        if (auto it = rule_by_id.find(rid); it != rule_by_id.end()) {
            if (it->second.enforcement_mode == "enforce") ++enforce_members;
            // Member guards (delivered by a deployed Baseline) targeting ONLINE agents
            // on a platform Guardian can't arm THIS guard type on yet → not-implemented,
            // never compliant (acb332a parity), gated on deployment like the census —
            // UNLESS the pair already owns a real status row (#4252: a pair the
            // agent-side Guardian DOES now arm, e.g. Linux Service, must not be
            // double-counted as both its real state and a synthetic notimpl).
            if (deployed_rules.count(rid)) {
                const std::string spark_type = spark_type_of(it->second.spec_json);
                for (const auto& [aid, aos] : online_os) {
                    if (guardian::guardian_guard_supported_on_platform(aos, spark_type) ||
                        !guardian::os_target_matches(it->second.os_target, aos))
                        continue;
                    if (has_real_status(real_status_pairs, aid, rid)) {
                        note_platform_matrix_stale(metrics_, aid, rid, spark_type);
                        continue;
                    }
                    ++total.notimpl;
                }
            }
        }
    }
    const int64_t obs_total = total.total();  // includes notimpl
    const int pct = obs_total > 0 ? static_cast<int>((total.ok * 100) / obs_total) : 0;
    const int agents = static_cast<int>(online.size());

    auto lower = [](std::string s) {
        for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        return s;
    };

    std::string h = "<a class=\"gp-back\" href=\"/guardian\">&larr; All baselines</a>";

    // Header + actions.
    h += "<div class=\"gp-head\"><div><div class=\"gp-titleline\"><h1>" + html_escape(b->name) +
         "</h1><span class=\"gp-pill " + std::string(deployed ? "dep" : "draft") + "\">" +
         (deployed ? "&#9679; deployed" : "&#9675; draft") + "</span></div><div class=\"gp-sub\">" +
         (b->description.empty() ? std::string("Baseline") : html_escape(b->description));
    if (deployed && b->deployed_at > 0)
        h += " &middot; deployed " + html_escape(format_iso_utc(b->deployed_at)) +
             (b->deployed_by.empty() ? "" : " by " + html_escape(b->deployed_by));
    // Actions use onclick + fetch (gpAction), not htmx hx-on: the page CSP forbids
    // 'unsafe-eval' and htmx compiles hx-on handlers with new Function. A deploy of a Baseline
    // with no member an agent can arm, and the delete of a deployed Baseline, carry the
    // acknowledgement in the URL together with confirmation text that says what it acknowledges.
    // The deploy button carries the acknowledgement by the same rule as the list's button
    // (`baseline_deploy_needs_ack`): when the Guard rows could not be read it carries none, and the
    // operation decides and refuses with its own message.
    const bool deploy_needs_ack =
        baseline_deploy_needs_ack(guard_rows_read, members_read, members, rule_by_id);
    h += "</div></div><div class=\"gp-actions\">"
         "<button class=\"gp-btn accent\" onclick=\"gpAction('POST','/fragments/guardian/baseline/" + bid +
         "/deploy" + std::string(deploy_needs_ack ? kAckQuery : "") + "',{confirm:'" +
         std::string(deployed ? "Re-deploy" : "Deploy") +
         " this Baseline? This changes what every in-scope agent enforces: the fleet enforces the "
         "union of all deployed Baselines." +
         std::string(deploy_needs_ack ? kDeployAckConfirm : "") + "'})\">" +
         std::string(deployed ? "Re-deploy" : "Deploy") +
         "</button><button class=\"gp-btn danger\" onclick=\"gpAction('POST','/fragments/guardian/baseline/" +
         bid + "/delete" + std::string(deployed ? kAckQuery : "") +
         "',{confirm:'Delete this baseline? Guards it uniquely delivers will be removed from "
         "agents on the next reconcile." + std::string(deployed ? kDeleteAckConfirm : "") +
         "',go:'/guardian'})\">Delete</button></div></div>";

    if (!members_read)
        h += "<div class=\"gp-banner\">The members of this Baseline could not be read. Reload the "
             "page to try again.</div>";
    else if (baseline_members_drifted(b->lifecycle, b->deployed_snapshot, members))
        h += "<div class=\"gp-banner\">Member Guards changed since last deploy &mdash; "
             "<b>Re-deploy</b> to apply to agents.</div>";

    // Compliance hero.
    h += "<div class=\"gp-sech\">Compliance &mdash; verdict projected by event order (uncertain or "
         "pending pairs are flagged)</div>";
    if (obs_total == 0) {
        h += "<div class=\"gp-note\">No device check-ins recorded yet &mdash; as deployed agents report each "
             "Guard's state (on change, piggybacked on the heartbeat) the breakdown appears here.</div>";
    } else {
        auto seg = [&](const char* col, int64_t n) -> std::string {
            if (n <= 0) return {};
            const int64_t w = (n * 100) / obs_total;
            return "<span style=\"width:" + std::to_string(w) + "%;background:" + col + "\">" +
                   (w >= 8 ? std::to_string(n) : "") + "</span>";
        };
        h += "<div class=\"gp-hero\"><div class=\"gp-pct\">" + std::to_string(pct) +
             "%<small>compliant &middot; " + std::to_string(agents) + " agent(s)</small></div>"
             "<div class=\"gp-hero-bar\"><div class=\"gp-bar\">" +
             seg("var(--ok)", total.ok) + seg("var(--warn)", total.drift) +
             seg("var(--bad)", total.err) + seg("var(--faint)", total.unk) + seg(kNotImplColor, total.notimpl) +
             "</div><div class=\"gp-legend\">"
             "<span><i style=\"background:var(--ok)\"></i>Compliant <b>" + std::to_string(total.ok) +
             "</b></span><span><i style=\"background:var(--warn)\"></i>Drifted <b>" +
             std::to_string(total.drift) + "</b></span><span><i style=\"background:var(--bad)\"></i>Error <b>" +
             std::to_string(total.err) + "</b></span><span><i style=\"background:var(--faint)\"></i>Unknown <b>" +
             std::to_string(total.unk) + "</b></span>" +
             (total.notimpl > 0 ? "<span><i style=\"background:" + std::string(kNotImplColor) +
                                      "\"></i>Not implemented <b>" + std::to_string(total.notimpl) + "</b></span>"
                                : std::string{}) +
             "</div></div></div>";
        if (total.uncertain > 0)
            h += "<div class=\"gp-note\">" + uncertain_phrase(total.uncertain) +
                 ": the figures above count each pair at the verdict the census holds, "
                 "which may not be the latest. " +
                 std::string(kUncertainRunbookPointer) + "</div>";
    }

    // Stat tiles (mode-aware: remediation tiles only when an Enforce member exists).
    auto tile = [](const std::string& n, const char* tone, const std::string& l, const std::string& sx) {
        return "<div class=\"gp-tile\"><div class=\"n " + std::string(tone) + "\">" + n +
               "</div><div class=\"l\">" + l + "</div>" +
               (sx.empty() ? "" : "<div class=\"sx\">" + sx + "</div>") + "</div>";
    };
    h += "<div class=\"gp-tiles\">";
    h += tile(members_read ? std::to_string(members.size()) : std::string("unreadable"), "info",
              "Member guards",
              members_read ? std::to_string(guards_drifting) + " drifting &middot; " +
                                 std::to_string(guards_ok) + " clean"
                           : std::string());
    if (members_read) {
        h += tile(std::to_string(agents), "", "Agents", "reporting now");
        h += tile(std::to_string(guards_drifting), guards_drifting ? "warn" : "good", "Guards drifting", "");
        h += tile(std::to_string(det), det ? "warn" : "mute", "Drift detected", "7d");
    } else {
        // The figures below are computed from the member list; with it unread they would read 0.
        h += tile("unreadable", "mute", "Agents", "");
        h += tile("unreadable", "mute", "Guards drifting", "");
        h += tile("unreadable", "mute", "Drift detected", "");
    }
    if (enforce_members > 0) {
        const int success_pct = (rem + fail > 0) ? static_cast<int>((rem * 100) / (rem + fail)) : 100;
        h += tile(std::to_string(rem), "good", "Remediated", "7d");
        h += tile(std::to_string(fail), fail ? "bad" : "mute", "Enforcement failed", "7d");
        h += tile(std::to_string(success_pct) + "%", "good", "Enforcement success", "");
    }
    h += "</div>";
    if (members_read && enforce_members == 0)
        h += "<div class=\"gp-note\"><b>Observe baseline</b> &mdash; no auto-remediation, so no "
             "enforcement-success tiles. Add an Enforce-mode Guard and a remediation block appears here.</div>";

    // Member guards — filterable table.
    h += "<div class=\"gp-sech\">Member guards (" +
         (members_read ? std::to_string(members.size()) : std::string("unreadable")) + ")</div>";
    if (!members_read) {
        h += "<div class=\"gp-placeholder\"><b>Members unreadable</b>"
             "The members of this Baseline could not be read. Reload the page to try again.</div>";
    } else if (members.empty()) {
        h += "<div class=\"gp-placeholder\"><b>No Guards in this Baseline</b>"
             "Add Guards from the Baselines list on the Guardian page.</div>";
    } else {
        h += "<div class=\"gp-filters\">"
             "<span class=\"gp-chip on\" data-gpf=\"m\" data-gpk=\"all\" onclick=\"gpFilter(this)\">All " +
             std::to_string(members.size()) + "</span>"
             "<span class=\"gp-chip\" data-gpf=\"m\" data-gpk=\"drift\" onclick=\"gpFilter(this)\">Drifting " +
             std::to_string(guards_drifting) + "</span>"
             "<span class=\"gp-chip\" data-gpf=\"m\" data-gpk=\"ok\" onclick=\"gpFilter(this)\">Compliant " +
             std::to_string(guards_ok) + "</span>"
             "<input class=\"gp-search\" type=\"search\" placeholder=\"Search guards&hellip;\" "
             "data-gpf=\"m\" oninput=\"gpSearch(this)\"></div>";
        h += "<table class=\"gp-table\"><thead><tr><th>Guard</th><th>Severity</th><th>Mode</th>"
             "<th>State now</th><th class=\"gp-num\">Detected 7d</th><th>Last activity</th></tr></thead><tbody>";
        for (const auto& rid : members) {
            std::string name = rid, sev;
            bool enf = false;
            if (auto it = rule_by_id.find(rid); it != rule_by_id.end()) {
                if (!it->second.name.empty()) name = it->second.name;
                sev = it->second.severity;
                enf = (it->second.enforcement_mode == "enforce");
            }
            StateRollup c;
            if (auto it = by_rule.find(rid); it != by_rule.end()) c = it->second;
            std::string rowstate, state;
            if (c.err > 0) { rowstate = "drift"; state = "<span class=\"gp-err\">errored &middot; " + std::to_string(c.err) + "</span>"; }
            else if (c.drift > 0) { rowstate = "drift"; state = "<span class=\"gp-drift\">drifted on " + std::to_string(c.drift) + "</span>"; }
            else if (c.ok > 0) { rowstate = "ok"; state = "<span class=\"gp-ok\">compliant &middot; " + std::to_string(c.ok) + "</span>"; }
            else if (c.unk > 0) { rowstate = "unk"; state = "<span class=\"gp-unk\">unknown &middot; " + std::to_string(c.unk) + "</span>"; }
            else { rowstate = "unk"; state = "<span class=\"gp-mute\">&mdash;</span>"; }
            if (c.uncertain > 0)
                state += " <span class=\"gp-drift\">&middot; " + std::to_string(c.uncertain) +
                         " uncertain</span>";
            const auto* a = act.count(rid) ? act[rid] : nullptr;
            const std::string sevpill =
                sev.empty() ? "<span class=\"gp-mute\">&mdash;</span>"
                            : "<span class=\"gp-pill sev-" + html_escape(sev) + "\">" + html_escape(sev) + "</span>";
            const std::string rurl = "/guardian/guard/" + html_escape(rid);
            h += "<tr class=\"click\" data-gpf=\"m\" data-gpstate=\"" + rowstate + "\" data-gpname=\"" +
                 html_escape(lower(name)) + "\" onclick=\"window.location='" + rurl + "'\">"
                 "<td><a href=\"" + rurl + "\">" + html_escape(name) + "</a></td><td>" + sevpill +
                 "</td><td><span class=\"gp-pill " + std::string(enf ? "enforce" : "observe") + "\">" +
                 (enf ? "Enforce" : "Observe") + "</span></td><td>" + state + "</td><td class=\"gp-num\">" +
                 std::to_string(a ? a->detected : 0) + "</td><td class=\"gp-mute\">" +
                 (a && !a->last_activity.empty() ? html_escape(a->last_activity.substr(0, 16)) : "&mdash;") +
                 "</td></tr>";
        }
        h += "</tbody></table>";
    }

    // Recent events for this Baseline's member Guards (from the drift-event log; a
    // quiet Baseline simply shows none — no extra fleet traffic).
    {
        std::unordered_set<std::string> member_set(members.begin(), members.end());
        std::string evs;
        int shown = 0;
        if (store_ && store_->is_open() && !member_set.empty()) {
            GuaranteedStateEventQuery q;
            q.limit = 100;
            for (const auto& e : store_->query_events(q)) {
                if (!member_set.count(e.rule_id)) continue;
                std::string gname = e.rule_id;
                if (auto it = rule_by_id.find(e.rule_id); it != rule_by_id.end() && !it->second.name.empty())
                    gname = it->second.name;
                evs += "<div class=\"gp-ev\"><span class=\"t\">" + html_escape(e.timestamp.substr(0, 19)) +
                       "</span><span class=\"gp-badge\">" + html_escape(e.event_type) + "</span><span>" +
                       html_escape(gname) + " &middot; <b>" + html_escape(e.agent_id.substr(0, 12)) +
                       "</b></span></div>";
                if (++shown >= 12) break;
            }
        }
        h += "<div class=\"gp-sech\">Recent events</div>";
        h += evs.empty() ? std::string("<div class=\"gp-note\">No drift events recorded for this "
                                       "Baseline's Guards yet.</div>")
                         : "<div>" + evs + "</div>";
    }

    // Assignment (deferred until management groups land).
    h += "<div class=\"gp-sech\">Assignment <span class=\"gp-mute gp-reg\">"
         "(management groups)</span></div>";
    if (assign.empty()) {
        h += "<div class=\"gp-placeholder\"><b>Targeting not available yet</b>"
             "Management-group targeting (included / excluded groups) lands when the global "
             "management-group feature is ready. Deploy currently applies this Baseline's enabled "
             "Guards fleet-wide (all agents, OS-filtered per Guard).</div>";
    } else {
        h += "<ul class=\"gp-list\">";
        for (const auto& a : assign)
            h += "<li>" + html_escape(a.disposition) + ": <code>" + html_escape(a.group_id) + "</code></li>";
        h += "</ul>";
    }
    return h;
}

std::string GuardianRoutes::render_guard_page_fragment(
    const std::string& guard_id, bool can_write, bool can_delete,
    const std::optional<std::vector<std::string>>& scope, std::size_t* visible_agents) const {
    // #4041: an ENGAGED scope (empty included -- deny-all, never the fleet) selects the reduced
    // page. `nullopt` is the unfiltered caller and leaves every byte below as it was.
    const bool confined = scope.has_value();
    std::unordered_set<std::string> in_scope;
    if (confined)
        in_scope.insert(scope->begin(), scope->end());
    if (visible_agents)
        *visible_agents = 0;
    std::string name = guard_id, severity, os = "all", os_target_raw = "windows", yaml, spec_json;
    bool real_rule = false, enabled = true, enforcing = false, degraded = false;
    if (store_ && store_->is_open()) {
        // get_rule is three-state (ADR-0038): found / genuinely absent / degraded.
        // A degrade must not read as "Guard not found" (that says the Guard is gone).
        auto r = store_->get_rule(guard_id);
        degraded = !r;
        if (r && *r) {
            const auto& rr = **r;
            real_rule = true;
            name = rr.name;
            severity = rr.severity;
            enforcing = (rr.enforcement_mode == "enforce");
            enabled = rr.enabled;
            os_target_raw = rr.os_target;  // raw (empty = all OSes), for os_target_matches
            os = rr.os_target.empty() ? "all" : rr.os_target;
            yaml = rr.yaml_source;
            spec_json = rr.spec_json;
        }
    }
    if (!real_rule)
        return "<a class=\"gp-back\" href=\"/guardian\">&larr; All guards</a>"
               "<div class=\"gp-placeholder\"><b>" +
               std::string(degraded ? "Guard data temporarily unavailable (store degraded) — try "
                                      "again shortly."
                                    : "Guard not found") +
               "</b></div>";

    // #2437-class guard: check nesting on the RAW stored spec_json text
    // BEFORE any parse of it below - spark_type_of's own parse, and the
    // "what it checks" parse further down that feeds render_assertion_values'
    // as_str(), which dump()s any non-string params value. B1/B2 close the
    // REST write side (both create and update reject an over-deep body
    // before derive_rule_spec), but this read path stays reachable against a
    // row written before that fix shipped, or by direct DB manipulation - a
    // routine page load must not crash the whole process. Treat a poisoned
    // spec_json as unusable for rendering rather than partially parsing it;
    // the rest of this page (fleet compliance, device census) does not
    // depend on spec_json and still renders normally. This is a read-only
    // display decision: it does not heal/rewrite the stored row, which this
    // function does not own.
    const bool spec_poisoned =
        !spec_json.empty() && mcp::json_exceeds_depth(spec_json, mcp::kMcpMaxJsonDepth);

    // Parsed once, outside the per-agent loop below (#4252): the input to
    // guardian::guardian_guard_supported_on_platform's guard-type-aware check.
    const std::string spark_type = spec_poisoned ? std::string{} : spark_type_of(spec_json);

    const std::string mode = enforcing ? "Enforce" : "Observe";
    const std::string mode_color = enforcing ? "var(--info)" : "var(--ink)";

    // Which DEPLOYED Baselines deliver this guard (link to their pages).
    std::string delivered = "<span class=\"gp-mute\">not in a deployed Baseline</span>";
    int baseline_count = 0;
    if (baseline_store_ && baseline_store_->is_open()) {
        std::string links;
        for (const auto& bid : baseline_store_->baselines_containing_rule(guard_id)) {
            auto b = baseline_store_->get_baseline(bid);
            if (!b || b->lifecycle != kBaselineDeployed) continue;
            ++baseline_count;
            if (!links.empty()) links += ", ";
            links += "<a href=\"/guardian/baseline/" + html_escape(bid) + "\">" + html_escape(b->name) + "</a>";
        }
        if (!links.empty()) delivered = links;
    }

    // "What it checks" — parse the structured spec for the assertion values.
    // Skipped entirely when spec_poisoned (see the guard above): values_html
    // stays empty and the "What it checks" section below renders the
    // explicit invalid-data state instead of attempting the parse.
    std::string values_html;
    if (!spec_poisoned && !spec_json.empty())
        if (auto j = nlohmann::json::parse(spec_json, nullptr, false); j.is_object())
            values_html = render_assertion_values(j.value("assertion", nlohmann::json::object()), mode_color);

    // Per-device census (current state per agent, from the status feed; offline → unknown).
    struct DevRow {
        std::string host;
        std::string agent_id;
        std::string state;
        std::string updated;
        bool online{false};
        bool uncertain{false};
    };
    std::vector<DevRow> devs;
    int64_t d_ok = 0, d_drift = 0, d_err = 0, d_unk = 0, d_notimpl = 0, d_uncertain = 0;
    if (store_ && store_->is_open()) {
        std::unordered_map<std::string, std::string> hostname;
        std::unordered_map<std::string, std::string> agent_os;  // connected agents → platform
        if (agents_json_fn_) {
            auto j = nlohmann::json::parse(agents_json_fn_(), nullptr, false);
            const nlohmann::json* arr =
                j.is_array() ? &j
                : (j.is_object() && j.contains("agents") && j["agents"].is_array()) ? &j["agents"] : nullptr;
            if (arr)
                for (const auto& a : *arr)
                    if (a.contains("agent_id") && a["agent_id"].is_string()) {
                        const auto id = a["agent_id"].get<std::string>();
                        hostname[id] = a.value("hostname", std::string{});
                        agent_os[id] = a.value("os", std::string{});
                    }
        }
        // (agent_id, guard_id) pair-keys that already have a real status row — the
        // #4252 exclusion index (see has_real_status); guard_id is fixed for this
        // whole page, so the composite key just carries it through for the one
        // predicate shared with the other 2 fold sites in this file.
        std::unordered_set<PairStatusKey, PairStatusKeyHash> seen;
        // #4037: same shared builder as the REST/MCP twins
        // (guardian_model.hpp::guardian_rule_agent_status_rows), so all three
        // surfaces compute this census identically. ADR-0038 fix (governance
        // finding SEC-2, ledger governance.d/4037-guardian-read-twins.*.jsonl):
        // a degraded read (nullopt) now returns a distinct placeholder BELOW,
        // instead of folding to an empty vector via value_or and rendering
        // "no devices report this guard" — indistinguishable from a genuinely
        // unreported guard. Matches the main guards-overview route's existing
        // posture (this file, ~line 401) and the per-device Guardian lens
        // (device_routes.cpp). See the sibling fix in
        // render_baseline_page_fragment's by_rule computation above in this
        // file for the same class of gap on the baseline detail page.
        auto status_rows = yuzu::server::guardian_rule_agent_status_rows(*store_, guard_id);
        if (!status_rows)
            return "<a class=\"gp-back\" href=\"/guardian\">&larr; All guards</a>"
                   "<div class=\"gp-placeholder\"><b>Guard status degraded</b><br>"
                   "Check server /healthz.</div>";
        for (const auto& s : *status_rows) {
            // Filtered BEFORE any count, so the tallies below are over exactly the visible rows.
            if (confined && in_scope.count(s.agent_id) == 0)
                continue;
            seen.insert(PairStatusKey{s.agent_id, guard_id});
            DevRow d;
            d.online = hostname.count(s.agent_id) > 0;
            d.host = (d.online && !hostname[s.agent_id].empty()) ? hostname[s.agent_id] : s.agent_id.substr(0, 12);
            d.agent_id = s.agent_id;
            d.updated = s.updated_at;
            d.uncertain = s.order_uncertain || s.projection_pending;
            if (d.uncertain)
                ++d_uncertain;
            d.state = d.online ? s.state : "unknown";
            if (d.state == "compliant") ++d_ok;
            else if (d.state == "drifted") ++d_drift;
            else if (d.state == "errored") ++d_err;
            else ++d_unk;
            devs.push_back(std::move(d));
        }
        // Connected agents this guard targets but whose platform Guardian cannot arm
        // THIS guard type on yet — they own no status row; surface them as "not
        // implemented" so a Mac never silently looks compliant or is omitted
        // (acb332a parity). Gated on the guard being DEPLOYED (baseline_count > 0):
        // a draft Guard reaches no device, so it has no not-implemented
        // device-guard pairs to show. `seen` (built above from the SAME
        // status_rows) already excludes any pair with a real status row — #4252:
        // a pair the agent-side Guardian DOES now arm (e.g. Linux Service) must
        // never be double-counted as both its real state and a synthetic
        // not-implemented row. Unlike the other 2 fold sites, this page was
        // ALREADY pair-deduped pre-#4252 (this `seen` check pre-dates the fix),
        // so a real-status pair here was never at risk of a duplicate DevRow —
        // note_platform_matrix_stale() is deliberately NOT called on this path;
        // the sites that could actually double-count (fleet/baseline additive
        // rollups) already fire it for the identical (agent, rule) pair whenever
        // those views are rendered.
        //
        // #4041: never on the REDUCED page. A fold row exists only
        // for a DEPLOYED Guard whose OS target matches the device, so even an in-scope row tells
        // a confined caller the Guard sits in a deployed Baseline and which OS it targets: facts
        // the reduced page otherwise withholds and its REST and MCP twins never give.
        if (baseline_count > 0 && !confined)
            for (const auto& [aid, aos] : agent_os) {
                if (has_real_status(seen, aid, guard_id)) continue;
                if (guardian::guardian_guard_supported_on_platform(aos, spark_type)) continue;
                if (!guardian::os_target_matches(os_target_raw, aos)) continue;
                DevRow d;
                d.online = true;
                d.agent_id = aid;
                d.host = !hostname[aid].empty() ? hostname[aid] : aid.substr(0, 12);
                d.state = "not-implemented";
                d.updated = guardian::platform_display_name(aos);  // platform name in the "As of" slot
                ++d_notimpl;
                devs.push_back(std::move(d));
            }
        auto rank = [](const std::string& st) {
            return st == "drifted" ? 0 : st == "errored" ? 1 : st == "compliant" ? 2
                   : st == "not-implemented" ? 3 : 4;
        };
        std::sort(devs.begin(), devs.end(), [&](const DevRow& a, const DevRow& b) {
            const int ra = rank(a.state), rb = rank(b.state);
            return ra != rb ? ra < rb : a.host < b.host;
        });
    }
    const int64_t d_total = d_ok + d_drift + d_err + d_unk + d_notimpl;
    const int pct = d_total > 0 ? static_cast<int>((d_ok * 100) / d_total) : 0;
    if (visible_agents)
        *visible_agents = devs.size();

    // 7-day activity for this guard. A fleet-wide count: never computed for a confined caller
    // (recomputing it per scope needs an event query with a scope, which does not exist).
    int64_t det = 0; std::string last_activity;
    if (!confined && store_ && store_->is_open())
        for (const auto& a : store_->rule_activity(format_iso_utc(now_epoch_seconds() - 7 * 86400)))
            if (a.rule_id == guard_id) { det = a.detected; last_activity = a.last_activity; break; }

    const std::string sevclass = severity.empty() ? "" : "sev-" + html_escape(severity);

    std::string h = "<a class=\"gp-back\" href=\"/guardian\">&larr; All guards</a>";
    if (confined) {
        // The reduced page (#4041): the id as title; none of the Guard's definition (name,
        // severity, mode, enabled state, spec, yaml, the Baselines delivering it), no Edit/Delete
        // or enable control -- mutations stay global-only -- and a one-line note on the limit.
        h += "<div class=\"gp-head\"><div><div class=\"gp-titleline\"><h1>" + html_escape(guard_id) +
             "</h1></div><div class=\"gp-sub\">Limited to the devices you are permitted to "
             "see.</div></div><div class=\"gp-actions\"><button class=\"gp-btn accent\" "
             "onclick=\"location.reload()\">Refresh</button></div></div>";
    } else {
        h += "<div class=\"gp-head\"><div><div class=\"gp-titleline\"><h1>" + html_escape(name) + "</h1>";
        if (!severity.empty())
            h += "<span class=\"gp-pill " + sevclass + "\">" + html_escape(severity) + "</span>";
        h += "<span class=\"gp-pill " + std::string(enforcing ? "enforce" : "observe") + "\">" + mode +
             "</span><span class=\"gp-pill" + std::string(enabled ? " dep" : "") + "\">" +
             (enabled ? "&#9679; enabled" : "&#9675; disabled") + "</span></div>"
             "<div class=\"gp-sub\">Delivered by <b>" + std::to_string(baseline_count) +
             " Baseline(s)</b> &middot; " + delivered + " &middot; reports on change (heartbeat)</div></div>"
             "<div class=\"gp-actions\">"
             "<button class=\"gp-btn accent\" onclick=\"location.reload()\">Refresh</button>"
             "<button class=\"gp-btn\" onclick=\"gpAction('POST','/fragments/guardian/guard/" +
             html_escape(guard_id) + "/enabled?value=" + (enabled ? "0" : "1") + "',{confirm:'" +
             (enabled ? "Disable" : "Enable") +
             " this Guard? The setting is saved now, but it only reaches agents on the next "
             "Baseline deploy or reconcile.'})\">" +
             (enabled ? "Disable" : "Enable") + "</button>";
        // Edit / Delete: drawn only when the render-time probe passed. Plain data-
        // attributes; the page shell's delegated handler opens the YuzuDialog (and
        // hides these buttons when the module did not load).
        const std::string gp_data = " data-gp-id=\"" + html_escape(guard_id) + "\" data-gp-name=\"" +
                                    html_escape(name) + "\"";
        if (can_write)
            h += "<button class=\"gp-btn\" data-gp-act=\"edit\"" + gp_data + " data-gp-severity=\"" +
                 html_escape(severity) + "\" data-gp-enabled=\"" + (enabled ? "1" : "0") +
                 "\" data-gp-mode=\"" + mode + "\">Edit</button>";
        if (can_delete)
            h += "<button class=\"gp-btn\" data-gp-act=\"delete\"" + gp_data + ">Delete</button>";
        h += "</div></div>";
    }

    if (!confined) {
        // What it checks.
        h += "<div class=\"gp-sech\">What it checks</div>";
        if (spec_poisoned) {
            // Distinct from "not available" below: this Guard DOES have a
            // stored structured spec, but it cannot be safely parsed/displayed
            // (#2437-class). Must never read as "no spec" or "guard not found".
            h += "<div class=\"gp-note\">This Guard's stored spec could not be displayed "
                 "(invalid data).</div>";
        } else if (values_html.empty()) {
            h += "<div class=\"gp-note\">This Guard's structured spec is not available.</div>";
        } else {
            h += "<div class=\"gp-spec\"><div class=\"k\">Mode</div><div style=\"color:" + mode_color +
                 ";font-weight:600\">" + mode + "</div><div class=\"k\">OS target</div><div>" + html_escape(os) +
                 "</div>" + values_html + "</div>";
        }
    }

    // Fleet compliance hero.
    h += std::string("<div class=\"gp-sech\">") +
         (confined ? "Compliance across your devices" : "Fleet compliance") +
         " &mdash; verdict projected by event order (uncertain or pending pairs are flagged)</div>";
    if (d_total == 0) {
        h += "<div class=\"gp-note\">No device has reported this Guard's state yet &mdash; states appear as "
             "deployed agents report (on change).</div>";
    } else {
        auto seg = [&](const char* col, int64_t n) -> std::string {
            if (n <= 0) return {};
            const int64_t w = (n * 100) / d_total;
            return "<span style=\"width:" + std::to_string(w) + "%;background:" + col + "\">" +
                   (w >= 8 ? std::to_string(n) : "") + "</span>";
        };
        h += "<div class=\"gp-hero\"><div class=\"gp-pct\">" + std::to_string(pct) +
             "%<small>compliant &middot; " + std::to_string(d_total) + " device(s)</small></div>"
             "<div class=\"gp-hero-bar\"><div class=\"gp-bar\">" +
             seg("var(--ok)", d_ok) + seg("var(--warn)", d_drift) + seg("var(--bad)", d_err) +
             seg("var(--faint)", d_unk) + seg(kNotImplColor, d_notimpl) + "</div><div class=\"gp-legend\">"
             "<span><i style=\"background:var(--ok)\"></i>Compliant <b>" + std::to_string(d_ok) +
             "</b></span><span><i style=\"background:var(--warn)\"></i>Drifted <b>" + std::to_string(d_drift) +
             "</b></span><span><i style=\"background:var(--bad)\"></i>Error <b>" + std::to_string(d_err) +
             "</b></span><span><i style=\"background:var(--faint)\"></i>Unknown <b>" + std::to_string(d_unk) +
             "</b></span>" +
             (d_notimpl > 0 ? "<span><i style=\"background:" + std::string(kNotImplColor) +
                                  "\"></i>Not implemented <b>" + std::to_string(d_notimpl) + "</b></span>"
                            : std::string{}) +
             "</div></div></div>";
        if (d_uncertain > 0)
            h += "<div class=\"gp-note\">" + uncertain_phrase(d_uncertain) +
                 ": each device is counted at the verdict the census holds, "
                 "which may not be the latest. " +
                 std::string(kUncertainRunbookPointer) + "</div>";
    }
    {
        auto tile = [](const std::string& n, const char* tone, const std::string& l, const std::string& sx) {
            return "<div class=\"gp-tile\"><div class=\"n " + std::string(tone) + "\">" + n +
                   "</div><div class=\"l\">" + l + "</div>" +
                   (sx.empty() ? "" : "<div class=\"sx\">" + sx + "</div>") + "</div>";
        };
        h += "<div class=\"gp-tiles\">";
        h += tile(std::to_string(d_drift), d_drift ? "warn" : "good", "Agents drifted",
                  "of " + std::to_string(d_total));
        // The activity, last-activity and Baselines tiles are fleet-wide or definition figures: a
        // confined caller gets only the tile derived from its own visible rows.
        if (!confined) {
            h += tile(std::to_string(det), det ? "warn" : "mute", "Drift detected", "7d");
            h += tile(last_activity.empty() ? "&mdash;" : html_escape(last_activity.substr(0, 16)), "", "Last activity", "");
            h += tile(std::to_string(baseline_count), "info", "Baselines", "delivering this guard");
        }
        h += "</div>";
    }
    if (!enforcing && !confined)
        h += "<div class=\"gp-note\"><b>Observe guard</b> &mdash; reports drift, no auto-remediation. Switch "
             "to Enforce and a remediation-effectiveness block appears here.</div>";

    // Per-device census (filterable, on-demand).
    h += "<div class=\"gp-sech\">Per-device status <span class=\"gp-mute gp-reg\">"
         "&mdash; on-demand census</span></div>";
    if (d_total == 0) {
        h += "<div class=\"gp-note\">No device reports yet.</div>";
    } else {
        h += "<div class=\"gp-filters\">"
             "<span class=\"gp-chip on\" data-gpf=\"d\" data-gpk=\"all\" onclick=\"gpFilter(this)\">All " +
             std::to_string(d_total) + "</span>"
             "<span class=\"gp-chip\" data-gpf=\"d\" data-gpk=\"drifted\" onclick=\"gpFilter(this)\">Drifted " +
             std::to_string(d_drift + d_err) + "</span>"
             "<span class=\"gp-chip\" data-gpf=\"d\" data-gpk=\"compliant\" onclick=\"gpFilter(this)\">Compliant " +
             std::to_string(d_ok) + "</span>"
             "<span class=\"gp-chip\" data-gpf=\"d\" data-gpk=\"unknown\" onclick=\"gpFilter(this)\">Unknown " +
             std::to_string(d_unk) + "</span>" +
             (d_notimpl > 0 ? "<span class=\"gp-chip\" data-gpf=\"d\" data-gpk=\"notimpl\" "
                              "onclick=\"gpFilter(this)\">Not impl " + std::to_string(d_notimpl) + "</span>"
                            : std::string{}) +
             "<input class=\"gp-search\" type=\"search\" placeholder=\"Search devices&hellip;\" "
             "data-gpf=\"d\" oninput=\"gpSearch(this)\"></div>";
        h += "<table class=\"gp-table\"><thead><tr><th>Device</th><th>Status</th><th>As of</th></tr></thead><tbody>";
        auto lower = [](std::string s) {
            for (auto& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            return s;
        };
        for (const auto& d : devs) {
            const bool ni = d.state == "not-implemented";
            const char* cls = d.state == "compliant" ? "gp-ok"
                            : d.state == "drifted"   ? "gp-drift"
                            : d.state == "errored"   ? "gp-err" : "gp-unk";
            const std::string statecell =
                ni ? "<span style=\"color:" + std::string(kNotImplColor) +
                         ";font-weight:500\">&#9679; not yet implemented</span>"
                   : "<span class=\"" + std::string(cls) + "\">&#9679; " + html_escape(d.state) +
                         "</span>" +
                         (d.uncertain
                              ? " <span class=\"gp-drift\" title=\"The ordering of this device's "
                                "verdict cannot be proven, or a retained event is not yet "
                                "reflected. " +
                                    std::string(kUncertainRunbookPointer) +
                                    "\">&middot; ordering uncertain</span>"
                              : std::string{});
            // not-impl rows carry the platform display name in `updated`, not a timestamp.
            const std::string as_of =
                ni ? "guard is a no-op on " + html_escape(d.updated)
                   : (d.updated.empty() ? "&mdash;" : html_escape(d.updated.substr(0, 16)));
            const std::string rowstate = ni ? "notimpl" : (d.state == "errored" ? "drifted" : d.state);
            h += "<tr data-gpf=\"d\" data-gpstate=\"" + rowstate + "\" data-gpname=\"" +
                 html_escape(lower(d.host)) + "\"><td class=\"" + std::string(d.online ? "" : "gp-mute") +
                 "\">" +
                 // agent_id is agent-supplied: one encoded path segment, and no link
                 // at all for an empty, `.` or `..` id (browsers collapse those).
                 (path_segment_ok(d.agent_id)
                      ? "<a href=\"/viz/host/" + url_path_segment(d.agent_id) +
                            "\" title=\"Open host detail\">" + html_escape(d.host) + "</a>"
                      : html_escape(d.host)) +
                 (d.online ? "" : " <span class=\"gp-mute\">(offline)</span>") +
                 "</td><td>" + statecell + "</td>"
                 "<td class=\"gp-mute\">" + as_of + "</td></tr>";
        }
        h += "</tbody></table>";
        h += "<div class=\"gp-note\">The census is a scoped, on-demand re-check &mdash; it loads when you open "
             "this page or hit Refresh, never on a timer.</div>";
    }
    return h;
}

std::string GuardianRoutes::render_guard_form_fragment() const {
    // Schema-driven "New Guard" modal: the operator picks a trigger type and only
    // that trigger's fields are shown, rendered from the compiled-in schema catalog
    // (so a new trigger/assertion type appears here with no UI change). Field names
    // map 1:1 to the structured Guard create_guard_from_form() decodes and feeds to
    // derive_rule_spec — the dashboard and the REST API produce identical specs +
    // validation. See guardian_form_render.{hpp,cpp}.
    return guardian::render_guard_form();
}

std::string GuardianRoutes::render_baseline_form_fragment() const {
    // Seed the Member-guards datalist with existing guard names (live wherever the
    // store has authored rules). The create itself is still a mock — the Baseline
    // backend (store + M:N membership + deploy fan-out) is deferred (contract
    // §6/§7). See guardian_form_render.cpp.
    std::vector<std::string> names;
    if (store_ && store_->is_open())
        for (const auto& r : store_->list_rules().value_or(std::vector<GuaranteedStateRuleRow>{}))
            names.push_back(r.name);
    return guardian::render_baseline_form(names);
}

std::string GuardianRoutes::render_baseline_edit_form_fragment(const std::string& baseline_id) const {
    std::vector<std::string> names;
    if (store_ && store_->is_open())
        for (const auto& r : store_->list_rules().value_or(std::vector<GuaranteedStateRuleRow>{}))
            names.push_back(r.name);

    // The Baseline row and its members come from ONE checked read, so the form can neither pair
    // a row with members from another moment nor show an empty member list for a failed read:
    // a save of that form would replace the stored members with nothing. On a degraded read, or
    // a Baseline that is gone, no form is shown and so there is nothing to save.
    if (!baseline_store_ || !baseline_store_->is_open())
        return empty_state("Baseline store unavailable", "Check server /healthz.");
    const auto view = baseline_store_->get_baseline_with_members(baseline_id);
    if (!view)
        return empty_state("Baseline temporarily unavailable",
                           "The Baseline could not be read, so it is not shown for editing. "
                           "Reload it in a moment.");
    if (!*view)
        return empty_state("Baseline not found", "It may have been deleted.");

    guardian::BaselineFormEdit ec;
    ec.baseline_id = baseline_id;
    ec.name = (*view)->baseline.name;
    ec.updated_at = (*view)->baseline.updated_at;
    // Pre-chip current members by their human name (fall back to rule_id).
    for (const auto& rid : (*view)->members) {
        std::string nm = rid;
        if (store_ && store_->is_open())
            if (auto r = store_->get_rule(rid); r && *r && !(*r)->name.empty())
                nm = (*r)->name;
        ec.selected.push_back(nm);
    }
    return guardian::render_baseline_form(names, ec);
}

// ── Route registration ───────────────────────────────────────────────────────

void GuardianRoutes::register_routes(httplib::Server& svr,
                                     AuthFn auth_fn,
                                     PermFn perm_fn,
                                     AuditFn audit_fn,
                                     EmitEventFn emit_event_fn,
                                     GuaranteedStateStore* store,
                                     BaselineStore* baseline_store,
                                     AgentsJsonFn agents_json_fn,
                                     PushFn push_fn,
                                     yuzu::MetricsRegistry* metrics,
                                     StepUpFn step_up_fn) {
    // Production adapter: wrap the httplib server in the route-sink seam and
    // delegate to the testable overload below (mirrors RestApiV1 / SettingsRoutes;
    // see http_route_sink.hpp). Lets the handlers be unit-tested in-process via
    // TestRouteSink without httplib's threaded acceptor (the #438 TSan trap).
    HttplibRouteSink sink(svr);
    register_routes(sink, std::move(auth_fn), std::move(perm_fn), std::move(audit_fn),
                    std::move(emit_event_fn), store, baseline_store, std::move(agents_json_fn),
                    std::move(push_fn), metrics, std::move(step_up_fn));
}

void GuardianRoutes::register_routes(HttpRouteSink& sink,
                                     AuthFn auth_fn,
                                     PermFn perm_fn,
                                     AuditFn audit_fn,
                                     EmitEventFn emit_event_fn,
                                     GuaranteedStateStore* store,
                                     BaselineStore* baseline_store,
                                     AgentsJsonFn agents_json_fn,
                                     PushFn push_fn,
                                     yuzu::MetricsRegistry* metrics,
                                     StepUpFn step_up_fn) {
    auth_fn_ = std::move(auth_fn);
    perm_fn_ = std::move(perm_fn);
    audit_fn_ = std::move(audit_fn);
    emit_event_fn_ = std::move(emit_event_fn);
    store_ = store;
    baseline_store_ = baseline_store;
    agents_json_fn_ = std::move(agents_json_fn);
    push_fn_ = std::move(push_fn);
    metrics_ = metrics;
    step_up_fn_ = std::move(step_up_fn);
    if (metrics_) {
        // Pre-seed the closed spark_type label set (#4252), per
        // docs/observability-conventions.md: a bounded-label counter is
        // initialised at startup so the family (+ HELP/TYPE) is present on a
        // healthy server and absent()-style alerts stay meaningful.
        metrics_->describe(
            "yuzu_server_guardian_platform_matrix_stale_total",
            "Guardian dashboard renders where the server's static guard-type/platform "
            "support matrix said an (agent, rule) pair could not arm, but the agent "
            "already reported real status for it - i.e. the matrix is stale for this "
            "spark type. Render-time only; not a continuous monitor.",
            "counter");
        for (std::string_view t : kMatrixStaleSparkTypes)
            metrics_->counter("yuzu_server_guardian_platform_matrix_stale_total",
                              {{"spark_type", std::string(t)}});
        metrics_->counter("yuzu_server_guardian_platform_matrix_stale_total",
                          {{"spark_type", kMatrixStaleSparkTypeUnknown}});
    }

    // -- Guardian dashboard page ------------------------------------------
    sink.Get("/guardian", [this](const httplib::Request& req, httplib::Response& res) {
        auto session = auth_fn_(req, res);
        if (!session) {
            res.set_redirect("/login");
            return;
        }
        res.set_content(kGuardianHtml, "text/html; charset=utf-8");
    });

    // -- Full-page detail (Baseline / Guard) ------------------------------
    // Auth-only static shell (mirrors /guardian); the page-content fragment it
    // hx-gets on load gates on GuaranteedState:Read. The id is already restricted
    // by the route's char class (the allowlist), so the {{FRAGMENT}}/{{TITLE}}
    // token substitution is safe — same approach as Fleet-Viz /viz/host/<id>.
    auto serve_detail_page = [](httplib::Response& res, const char* title,
                                const std::string& fragment) {
        std::string html(kGuardianDetailPageHtml);
        auto sub = [&](const std::string& tok, const std::string& val) {
            for (auto p = html.find(tok); p != std::string::npos; p = html.find(tok, p + val.size()))
                html.replace(p, tok.size(), val);
        };
        sub("{{TITLE}}", title);
        sub("{{FRAGMENT}}", fragment);
        res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
        res.set_content(std::move(html), "text/html; charset=utf-8");
    };
    sink.Get(R"(/guardian/baseline/([A-Za-z0-9._\-]+))",
            [this, serve_detail_page](const httplib::Request& req, httplib::Response& res) {
                auto session = auth_fn_(req, res);
                if (!session) { res.set_redirect("/login"); return; }
                serve_detail_page(res, "Yuzu \xE2\x80\x94 Baseline",
                                  "/fragments/guardian/baseline/" + req.matches[1].str() + "/page");
            });
    sink.Get(R"(/guardian/guard/([A-Za-z0-9._\-]+))",
            [this, serve_detail_page](const httplib::Request& req, httplib::Response& res) {
                auto session = auth_fn_(req, res);
                if (!session) { res.set_redirect("/login"); return; }
                serve_detail_page(res, "Yuzu \xE2\x80\x94 Guard",
                                  "/fragments/guardian/guard/" + req.matches[1].str() + "/page");
            });

    // The data-bearing GET fragments below gate on GuaranteedState:Read (M1 /
    // #1209) — they expose rule names, scope expressions, yaml_source and the
    // drift timeline, which for an enforcement subsystem must require the same
    // securable the REST read API does, not bare authentication. perm_fn_
    // subsumes the auth check (it authenticates, then authorises), matching the
    // Write/Push POST handlers below. The page shell stays auth-only: it is
    // static chrome with no rule data, and a non-Read principal simply sees every
    // fragment return 403.

    // -- Status rollup (view = fleet|guard|agent|mgroup|baseline) ----------
    // deny_service_scoped_ runs BEFORE perm_fn_ (independent of RBAC on/off
    // branch ordering inside require_permission — see its doc comment):
    // require_permission's service-token branch checks only the ITServiceOwner
    // ROLE, never the token's own service-tag scope, so perm_fn_ alone would
    // let a token scoped to one service read this fleet-wide view. Blanket
    // deny (not a per-agent scope, mirrors the fleet /guaranteed-state/events
    // REST deny) since these fragments have no single agent_id to confine a
    // per-target check against.
    sink.Get("/fragments/guardian/status",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                const std::string view = req.has_param("view") ? req.get_param_value("view") : "fleet";
                res.set_content(render_status_fragment(view), "text/html; charset=utf-8");
            });

    // -- Guards list -------------------------------------------------------
    sink.Get("/fragments/guardian/guards",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_guards_fragment(), "text/html; charset=utf-8");
            });

    // -- Event timeline (optional ?type= / ?severity= filters) — fleet-wide,
    // full agent_id per row (SEC-2): same blanket deny as /status above.
    sink.Get("/fragments/guardian/events",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                const std::string tf = req.has_param("type") ? req.get_param_value("type") : "";
                const std::string sf = req.has_param("severity") ? req.get_param_value("severity") : "";
                res.set_content(render_events_fragment(tf, sf), "text/html; charset=utf-8");
            });

    // -- Per-guard detail (content for the /guardian/guard/<id> full page) --
    // Worst SEC-2 disclosure: agent_id + hostname + state + updated_at for
    // EVERY reporting agent, fleet-wide, for one rule. Blanket service-token
    // deny (as above) plus an accountability audit-on-open — a control
    // separate from authorization. Verb is `guaranteed_state.rule.view`, NOT
    // device_routes.cpp's `guardian.device.view`: that verb's established
    // contract (its only other emitter, target_type="Agent") means "an
    // operator viewed THIS DEVICE's Guardian state" — this drilldown is the
    // opposite shape, fleet-wide agents for ONE rule, so reusing it would
    // silently corrupt a SIEM/works-council query filtering that verb by
    // target_type=Agent. `target_type="GuaranteedState"` matches every other
    // rule/guard-scoped verb in this file (guaranteed_state.rule.*,
    // guaranteed_state.baseline.*). GuardianRoutes::AuditFn returns a persist bool,
    // and both view rows below proceed whatever it says (set-and-proceed, the idiom
    // of this file's read fragments): a transient audit hiccup must not blank this
    // operator's lens, and a denial is not a leak. The confined row goes through
    // `emit_behavioral_audit`, so its failure sets `Sec-Audit-Failed: true`; the
    // global row is a direct call whose result is dropped (unchanged by #4041). Mutations
    // differ: they fail closed (update/delete/enable) per ADR-0033 §9.
    //
    // #4041: read admission is the ADR-0017 list-read gate (`list_read_fn_`), the SAME closure
    // the REST and MCP twins of this read use, and it is the SOLE read gate (never stacked with
    // `perm_fn_`). A group-only caller is admitted to its own devices and gets the REDUCED page
    // (see render_guard_page_fragment); a global holder gets the unchanged full page. An unwired
    // gate is a misconfiguration and fails closed (503), never an ungated render. The Write and
    // Delete probes below stay on `perm_fn_` (they only decide which buttons are drawn, and a
    // confined page draws none): mutations stay global-only.
    sink.Get(R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/page)",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!list_read_fn_) {
                    spdlog::error("GET /fragments/guardian/guard/{{id}}/page: list_read_fn_ "
                                  "unwired -- misconfigured call site; failing closed");
                    res.status = 503;
                    res.set_content("<div class=\"gp-note\">Guard page unavailable.</div>",
                                    "text/html; charset=utf-8");
                    return;
                }
                auto gate = list_read_fn_(req, res, "GuaranteedState", "Read");
                if (!gate.admitted) return;
                const std::string guard_id = req.matches[1].str();
                const bool confined = gate.scope.has_value();
                if (!confined) {
                    // Unchanged: audit on open, then the full render.
                    if (audit_fn_)
                        audit_fn_(req, "guaranteed_state.rule.view", "success", "GuaranteedState",
                                  guard_id,
                                  "per-guard fleet-wide agent status drilldown via dashboard fragment");
                    // Render-only capability probe, once per page load: a scratch response
                    // absorbs perm_fn_'s 403 so a denial never touches the real one.
                    // A supervised-tier token is ticketed on both pairs on this
                    // transport (a render has no ticket flow); the hint
                    // answers from the session so the probe writes no auth.approval_required
                    // row (mcp::approval_gated_hint).
                    std::string tier;
                    {
                        httplib::Response scratch; // list_read_fn_ already authenticated
                        if (const auto session = auth_fn_(req, scratch))
                            tier = session->mcp_tier;
                    }
                    httplib::Response probe;
                    const bool can_write =
                        !mcp::approval_gated_hint(tier, "GuaranteedState", "Write") &&
                        perm_fn_(req, probe, "GuaranteedState", "Write");
                    probe = httplib::Response{};
                    const bool can_delete =
                        !mcp::approval_gated_hint(tier, "GuaranteedState", "Delete") &&
                        perm_fn_(req, probe, "GuaranteedState", "Delete");
                    res.set_content(render_guard_page_fragment(guard_id, can_write, can_delete),
                                    "text/html; charset=utf-8");
                    return;
                }
                // Confined: render first (the audit row carries the number of device rows shown),
                // no controls whatever the caller's global Write/Delete grants say. The row goes
                // through `emit_behavioral_audit` so a persist failure sets `Sec-Audit-Failed:
                // true`; the page still renders (set-and-proceed, the HTML posture). The global
                // branch above keeps its direct call, unchanged.
                std::size_t shown = 0;
                auto body = render_guard_page_fragment(guard_id, false, false, gate.scope, &shown);
                (void)detail::emit_behavioral_audit(
                    audit_fn_, req, res, "guaranteed_state.rule.view", "success",
                    "GuaranteedState", guard_id,
                    "per-guard agent status drilldown via dashboard fragment "
                    "scope=confined agents=" + std::to_string(shown));
                res.set_content(std::move(body), "text/html; charset=utf-8");
            });

    // -- Baselines list ----------------------------------------------------
    sink.Get("/fragments/guardian/baselines",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_baselines_fragment(), "text/html; charset=utf-8");
            });

    // -- Per-baseline detail (content for the /guardian/baseline/<id> page) --
    // Discloses an agent_id 12-char prefix per member (SEC-2, milder than the
    // guard drilldown but still identity-adjacent fleet-wide): same blanket
    // deny as /status above.
    sink.Get(R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/page)",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_baseline_page_fragment(req.matches[1].str()),
                                "text/html; charset=utf-8");
            });

    // -- Create forms ------------------------------------------------------
    // Important finding from external review (PR #3156): missed alongside
    // the data-bearing fragments above - baseline-form and the edit form
    // both call store_->list_rules() to seed a Member-guards datalist,
    // disclosing the fleet-wide rule catalogue (and, for edit, one
    // baseline's own name + member rules) to an otherwise-unconfined
    // service-scoped token. guard-form only serves the compiled-in schema
    // catalog (no live data), but is brought under the same deny for
    // consistency with every other GuaranteedState:Read fragment in this
    // file.
    sink.Get("/fragments/guardian/guard-form",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_guard_form_fragment(), "text/html; charset=utf-8");
            });
    sink.Get("/fragments/guardian/baseline-form",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_baseline_form_fragment(), "text/html; charset=utf-8");
            });
    // Edit-Baseline modal form (pre-filled name + member chips).
    sink.Get(R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/edit)",
            [this](const httplib::Request& req, httplib::Response& res) {
                if (deny_service_scoped_(req, res)) return;
                if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                res.set_content(render_baseline_edit_form_fragment(req.matches[1].str()),
                                "text/html; charset=utf-8");
            });

    // -- Structured create (Guard) ----------------------------------------
    // Build a structured Guard from the create-form fields and persist it via
    // the shared derive_rule_spec path (single source with the REST create).
    sink.Post("/fragments/guardian/guards",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (deny_service_scoped_mutation_(req, res, "Write",
                                                   "guaranteed_state.rule.create", ""))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.rule.create", "")) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Write")) return;
                 create_guard_from_form(req, res);
             });

    // -- Live guard control: enable/disable (STATE-ONLY) ------------------
    // Edits a Guard's global enabled flag; does NOT deploy (Guards are not
    // individually deployable — only Baselines are). Write only — no Push — since
    // the change propagates on the next Baseline deploy / heartbeat reconcile
    // (docs/guardian-baseline-model.md). There is deliberately NO mode toggle:
    // Watch/Enforce is fixed at creation (a different posture is a different Guard).
    sink.Post(R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/enabled)",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Write",
                                                   "guaranteed_state.rule.update", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.rule.update", id)) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Write")) return;
                 const bool enable = req.has_param("value") && req.get_param_value("value") == "1";
                 apply_guard_change(req, res, id, enable);
             });

    // -- Guard edit / delete twins (N3) -----------------------------------
    // Fetch-driven (YuzuDialog.request): JSON answers with real statuses so the
    // 401 step-up envelope reaches the dialog. Gate order: service-scope deny,
    // same-site (csrf_denied audit), RBAC, then step-up + the mutation itself.
    sink.Post(R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/update)",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Write",
                                                   "guaranteed_state.rule.update", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.rule.update", id)) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Write")) return;
                 update_guard_action(req, res, id);
             });
    sink.Post(R"(/fragments/guardian/guard/([A-Za-z0-9._\-]+)/delete)",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Delete",
                                                   "guaranteed_state.rule.delete", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.rule.delete", id)) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Delete")) return;
                 delete_guard_action(req, res, id);
             });

    // -- Structured create (Baseline) -------------------------------------
    // Persist a draft Baseline (name + member guards) via BaselineStore. Device
    // targeting (management-group assignment) + deploy are set afterwards.
    sink.Post("/fragments/guardian/baselines",
             [this](const httplib::Request& req, httplib::Response& res) {
                 if (deny_service_scoped_mutation_(req, res, "Write",
                                                   "guaranteed_state.baseline.create", ""))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.baseline.create", "")) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Write")) return;
                 create_baseline_from_form(req, res);
             });

    // -- Deploy / Re-deploy (Baseline-level) ------------------------------
    // Marks the Baseline deployed and converges the fleet to the union of all
    // deployed Baselines' enabled members (fleet-wide for now — management-group
    // targeting is deferred). Requires Push (it changes what agents enforce).
    sink.Post(R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/deploy)",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Push",
                                                   "guaranteed_state.baseline.deploy", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.baseline.deploy", id)) return;
                 // A session an MCP token authenticated deploys through the MCP tool, whose
                 // approval ticket and waiver check this route does not carry.
                 if (deny_mcp_tier_baseline_lifecycle_(req, res, "guaranteed_state.baseline.deploy",
                                                       id, "deploy", "deploy_guardian_baseline"))
                     return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Push")) return;
                 deploy_baseline(req, res, id);
             });

    // -- Edit a Baseline (rename + add/remove member guards) --------------
    // Note: this no-suffix POST is registered AFTER /deploy and /delete; the
    // member regex excludes '/', so it never shadows the suffixed routes.
    sink.Post(R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+)/delete)",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Delete",
                                                   "guaranteed_state.baseline.delete", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.baseline.delete", id)) return;
                 if (deny_mcp_tier_baseline_lifecycle_(req, res, "guaranteed_state.baseline.delete",
                                                       id, "delete", "delete_guardian_baseline"))
                     return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Delete")) return;
                 delete_baseline_action(req, res, id);
             });
    sink.Post(R"(/fragments/guardian/baseline/([A-Za-z0-9._\-]+))",
             [this](const httplib::Request& req, httplib::Response& res) {
                 const std::string id = req.matches[1].str();
                 if (deny_service_scoped_mutation_(req, res, "Write",
                                                   "guaranteed_state.baseline.update", id))
                     return;
                 if (deny_cross_origin_(req, res, "guaranteed_state.baseline.update", id)) return;
                 if (!perm_fn_(req, res, "GuaranteedState", "Write")) return;
                 // Every refusal re-renders the edit form, which shows the stored name and
                 // members, so the save needs the Read the form's own GET needs: a caller who
                 // could never open the form must not get its contents back from a failed save.
                 if (!perm_fn_(req, res, "GuaranteedState", "Read")) return;
                 update_baseline_from_form(req, res, id);
             });
}

} // namespace yuzu::server
