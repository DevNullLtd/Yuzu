#pragma once

/// @file rest_audit.hpp
///
/// Shared "emit a behavioural-data access audit, surface a persist failure"
/// helper for the per-device / per-signal PII routes (`dex.device.view`,
/// `guardian.device.view`, `dex.signal.view`) across the REST API, the
/// dashboard fragments, and the MCP tool surface.
///
/// Factored out of the per-site copies that drifted (#1647): the original
/// fix-up of these routes happened endpoint-by-endpoint, so each surface grew
/// its own slightly-different snippet — some discarded the `AuditFn` bool
/// entirely, some set the header but lacked a `try/catch`, some failed closed
/// and some proceeded. Every behavioural-data route now routes through ONE
/// kernel here so the catch-arm log, the `Sec-Audit-Failed` header, and the
/// persist-bool contract can never diverge between surfaces again.
///
/// SOC 2 CC7.2 (audit-anomaly monitoring) + CC6.1 (access-event capture):
/// a per-person behavioural read whose audit row silently fails to persist —
/// the audit DB is locked/full, or a `bad_alloc`-class allocation throws —
/// must never look like a clean, audited read to the consumer. That is the
/// originating threat (#1623 review HIGH): a CMDB / ServiceNow integration
/// reading audited-evidence data with no `guardian.device.view` row AND no
/// out-of-band signal.
///
/// `try_persist_audit` is the channel-agnostic kernel; the per-channel
/// failure signal is layered on top:
///   * HTTP routes wrap it with `emit_behavioral_audit`, which sets the
///     `Sec-Audit-Failed: true` response header on failure. The caller then
///     picks its posture from the returned bool — HTML dashboard fragments
///     that render a lens PROCEED and render (a transient audit hiccup must
///     not blank the operator's lens; the header carries the signal), REST
///     JSON integrations FAIL CLOSED (503) so a downstream CMDB never records
///     evidence-less PII as audited. A fragment that carries a REST route's
///     whole JSON document in a script tag, rather than rendered HTML, takes
///     the REST posture: the two viz topology fragments FAIL CLOSED (503, the
///     same envelope as their REST routes).
///   * MCP wraps the kernel itself (JSON-RPC has no response-header channel)
///     and surfaces the gap through its own body field, or, for the tools that
///     take the fail-closed posture (the viz topology tools among them),
///     answers a retryable error with no data.
///
/// A null / empty `audit_fn` means the deployment runs audit-off; that is NOT
/// a persistence failure, so the kernel returns `true` and sets no header —
/// the established `AuditFn` contract (callers that fail closed must keep
/// serving when audit is simply disabled). One deliberate exception is a
/// mutation's `attempted` row (`DashboardRoutes::audit_attempted`, #3619): it
/// refuses on an unwired sink, because the mutation must not run without a
/// row; production always wires the sink there (`server.cpp`), and audit-off
/// still reports the row as persisted from inside `audit_log`.
///
/// **`result` semantics (#4858) — read this before assuming "success" means
/// "data was shown".** The bool returned by `try_persist_audit`/
/// `emit_behavioral_audit` is the PERSIST outcome (did the audit row make it
/// to durable storage) — it is orthogonal to the `result` STRING passed in as
/// an audit-row field, and it is that string's meaning which varies by site:
///   * MOST call sites — the dashboard fragments and most fail-closed REST
///     gates (`dex.device.view`, `dex.signal.view`), the MCP
///     `get_dex_device_app_perf` tool's `dex.device.app_perf.view` row, AND
///     the MCP `list_guardian_events` tool's `dex.device.view` row — audit
///     BEFORE the read with a literal `result="success"`, asserting
///     only that the request was authorised and the read was ATTEMPTED. It
///     does **not** assert data was disclosed: a subsequent store-level
///     degrade (see `yuzu_server_guardian_read_degrade_total`,
///     `yuzu_server_app_perf_read_degrade_total`, `docs/user-manual/
///     metrics.md`) can still leave the dashboard rendering a placeholder, or
///     the REST/MCP caller getting a 503/retryable error, on top of an
///     already recorded `success` audit row.
///   * Some surfaces instead audit AFTER the read and set `result` by ACTUAL
///     outcome — the Guardian REST/MCP twins (e.g. `guardian.device.view`
///     on REST/MCP and the device-page Guardian lens fragment, which pass
///     `rows ? "success" : "failure"`)
///     and `dex.app_perf.devices.view` record `success`/`failure` reflecting
///     whether the read itself succeeded, not merely whether it was
///     authorised and attempted.
///   * A third posture: the MCP `get_dex_device_score` tool's
///     `dex.device.view` behavioural row audits AFTER the read (`model =
///     dex_api_->device_score(...)` runs first) but records a CONSTANT
///     `"success"` regardless of `model.degraded` (the set-and-proceed
///     convention — the tool response body carries the degrade signal
///     instead of the audit row). This is NOT the same posture as
///     `get_dex_device_app_perf` above, despite both being MCP DEX
///     behavioural rows — do not assume the two share an ordering. The MCP
///     `get_dex_device_history` tool's `dex.device.view` row shares this
///     THIRD posture exactly (audits after `dex_api_->device_history(...)`
///     runs, with the same constant `"success"`) — two different MCP tools
///     emitting the same verb under the same post-read-constant-success
///     convention, not a drift between them.
///   * `guardian.device.view` is audited post-read-by-outcome on REST, MCP
///     and (since #7217) the device-page Guardian lens dashboard fragment
///     (`device_lens_routes.cpp`, set-and-proceed on that HTML surface): all
///     three record `success`/`failure` by the read's actual outcome. Rows
///     written by earlier builds on the lens carry a constant `"success"`
///     written BEFORE the read, so a historical lens row can say `success`
///     for a read that rendered the degraded placeholder.
///   * the 22 `device.live.<kind>` verbs, one per kind of the one live kind
///     table (`live_model.hpp`; all 22 kinds are served by the per-device
///     live read: REST `POST /api/v1/dex/devices/{id}/live` and MCP
///     `get_device_live`) audit BEFORE the dispatch with `result="requested"`
///     and fail closed: the row says only that the probe was authorised and
///     is about to be sent. Nothing is sent when it cannot be stored (while
///     audit is on). What happened afterwards is a later `failure` row on the
///     same verb (nothing sent, a permission withdrawn or unreadable) or the
///     answer itself; the MCP tool adds a generic `mcp.get_device_live` row
///     after a successful answer. process_tree is a two-command read: its
///     `requested` row names both pairs, and an answer served WITHOUT the
///     connections (Linux, an unreadable OS, a refused or late second pair)
///     adds a set-and-proceed `partial` row of the same verb, detail
///     `connections_omitted reason=<token>`; the request itself is still an
///     `ok` (no new outcome word and no metric change). The device-page "Get live info" panel
///     audits AFTER the dispatch (`dispatched`/`no_agents`, set-and-proceed).
/// These postures are a known, accepted split across surfaces, not a bug in
/// any one of them — an auditor reading raw rows must not assume one meaning
/// fleet-wide, and must key off (verb, surface), not verb alone. Converging
/// them onto one posture is deferred to the WS-B2 audit-relocation step
/// (ADR-0031); this comment documents the CURRENT state, not a target one.

#include <httplib.h>
#include <spdlog/spdlog.h>

#include "rest_a4_envelope_http.hpp" // a4_error — the JSON refusal of refuse_unsafe_device_id_a4
#include "web_utils.hpp" // audit_token — CWE-117 neutralisation for a hostile target_id (#4665)

#include <yuzu/server/auth_types.hpp> // auth::agent_id_is_audit_safe

#include <exception>
#include <string>
#include <type_traits>

namespace yuzu::server::detail {

/// Channel-agnostic kernel: call the access-audit hook, capturing the persist
/// result behind a `try/catch`. The realistic false-return path is already
/// logged + metric-bumped inside `AuditStore::log` (it bumps
/// `yuzu_server_audit_emit_failed_total`); the throw arm (`bad_alloc`-class)
/// is otherwise SILENT, so we log it here — the catch-arm log #1647 asked for.
/// Returns the persist outcome (true == durably audited OR audit-off) — this
/// is NOT the same thing as the caller-supplied `result` STRING argument
/// (`"success"`/`"failure"`, written into the audit row itself); see the file
/// banner's "`result` semantics (#4858)" section for what THAT string means,
/// which varies by calling site (pre-read vs post-read audit posture).
///
/// `AuditFn` is templated so either `RestApiV1::AuditFn`, `DexRoutes::AuditFn`,
/// or `mcp::McpServer::AuditFn` (all `std::function<bool(req, action, result,
/// target_type, target_id, detail)>`) binds without this header depending on
/// any one route class.
template <class AuditFn>
[[nodiscard]] inline bool try_persist_audit(const AuditFn& audit_fn, const httplib::Request& req,
                                            const std::string& action, const std::string& result,
                                            const std::string& target_type,
                                            const std::string& target_id,
                                            const std::string& detail) {
    // The three route classes all alias the SAME bool(req, 5×string) signature;
    // the template just avoids depending on any one of them. Pin the contract so a
    // wrong-arity / void-returning callable fails with a readable message rather
    // than a deep std::function spew (governance arch-S1 / cpp-expert).
    static_assert(
        std::is_invocable_r_v<bool, const AuditFn&, const httplib::Request&, const std::string&,
                              const std::string&, const std::string&, const std::string&,
                              const std::string&>,
        "AuditFn must be bool(const httplib::Request&, action, result, target_type, target_id, "
        "detail)");
    if (!audit_fn)
        return true; // audit-off deployment — not a persist failure; serve.
    try {
        return audit_fn(req, action, result, target_type, target_id, detail);
    } catch (const std::exception& e) {
        spdlog::warn("audit_fn threw on behavioural-data route action={} target={}: {}", action,
                     audit_token(target_id), e.what());
    } catch (...) {
        spdlog::warn("audit_fn threw (non-std exception) on behavioural-data route action={} "
                     "target={}",
                     action, audit_token(target_id));
    }
    return false;
}

/// Same guarantees as `try_persist_audit`, for a sink that STAMPS the principal
/// explicitly rather than re-deriving it from the request.
///
/// Needed wherever the audit row is written at a moment when the request's credential
/// no longer resolves — the motivating case is `mcp.stream.close` on a
/// `credential_revoked` teardown, where re-deriving would leave the actor blank on
/// precisely the rows that evidence the revocation control.
template <typename PrincipalAuditFn, typename PrincipalT>
[[nodiscard]] inline bool
try_persist_audit_for_principal(const PrincipalAuditFn& audit_fn, const httplib::Request& req,
                                const std::string& action, const std::string& result,
                                const PrincipalT& principal, const std::string& target_type,
                                const std::string& target_id, const std::string& detail) {
    // NOTE the actor is a distinct STRUCT type, not more strings. That is what makes this
    // assert meaningful: is_invocable_r_v checks arity and return type only, so a sink whose
    // same-typed string parameters were transposed would satisfy it silently.
    static_assert(std::is_invocable_r_v<bool, const PrincipalAuditFn&, const httplib::Request&,
                                        const std::string&, const std::string&, const PrincipalT&,
                                        const std::string&, const std::string&,
                                        const std::string&>,
                  "PrincipalAuditFn must be bool(const httplib::Request&, action, result, "
                  "principal-struct, target_type, target_id, detail)");
    if (!audit_fn)
        return true; // audit-off deployment — not a persist failure; serve.
    try {
        return audit_fn(req, action, result, principal, target_type, target_id, detail);
    } catch (const std::exception& e) {
        spdlog::warn("principal audit_fn threw action={} target={}: {}", action,
                     audit_token(target_id), e.what());
    } catch (...) {
        spdlog::warn("principal audit_fn threw (non-std exception) action={} target={}", action,
                     audit_token(target_id));
    }
    return false;
}

/// HTTP wrapper: `try_persist_audit` + set the `Sec-Audit-Failed: true`
/// response header on failure. Returns the persist outcome so the caller picks
/// its posture (HTML fragments that render a lens PROCEED and render; REST JSON, and a fragment
/// that carries a REST route's whole JSON document, FAIL CLOSED 503).
/// `[[nodiscard]]` so a future REST route can't silently drop the bool and serve
/// PII after a known audit-persist failure (#1651 review K4) — the HTML
/// set-and-proceed callers, which legitimately ignore it (the header side effect
/// is the point), discard it explicitly with `(void)`.
///
/// This wrapper is shared by BOTH audit postures the file banner describes —
/// the `result` string a caller passes in is decided at the CALL SITE, not by
/// this function: most callers audit BEFORE the read with a literal
/// `"success"` (authorised-and-attempted, not disclosed — a degraded read
/// afterwards can still render a placeholder / 503 on top of that row), while
/// a few (e.g. `guardian.device.view`) audit AFTER the read and pass
/// `rows ? "success" : "failure"` by actual outcome. Either way this
/// function's OWN return value is the unrelated persist outcome (see
/// `try_persist_audit` above) — see the file banner's "`result` semantics
/// (#4858)" section before reading anything into a `result` value from this
/// signature alone.
template <class AuditFn>
[[nodiscard]] inline bool emit_behavioral_audit(const AuditFn& audit_fn, const httplib::Request& req,
                                  httplib::Response& res, const std::string& action,
                                  const std::string& result, const std::string& target_type,
                                  const std::string& target_id, const std::string& detail) {
    const bool persisted =
        try_persist_audit(audit_fn, req, action, result, target_type, target_id, detail);
    // Set the flag at most once per response. httplib's set_header EMPLACES into a
    // header multimap (append, not replace), so a route that calls this helper more
    // than once on the same `res` — the echo.dns.read + echo.arp.read pair and the
    // per-source echo.sources.configure loop — would emit duplicate `Sec-Audit-Failed`
    // field-lines if several audits failed. The guard keeps the header idempotent for
    // a strict downstream parser; single-call callers are unaffected (#1647 follow-up).
    if (!persisted && !res.has_header("Sec-Audit-Failed"))
        res.set_header("Sec-Audit-Failed", "true");
    return persisted;
}

/// Refusal for a device id that fails the audit-trail floor (`auth::agent_id_is_audit_safe`) on
/// an HTML fragment route: answers 400 with a static `Invalid device id.` note and returns true
/// (the handler then returns). Call it FIRST, before the scoped permission check and before any
/// audit write, because the id reaches `target_id` on the permission-denial audit and on every
/// row the route writes, and the audit store keeps CR, LF and TAB. It writes no audit row
/// itself, so a refused id leaves no row at all. Never put request data in the note.
[[nodiscard]] inline bool refuse_unsafe_device_id(httplib::Response& res, const std::string& id) {
    if (auth::agent_id_is_audit_safe(id))
        return false;
    res.status = 400;
    res.set_content("<div class=\"gp-note\">Invalid device id.</div>", "text/html; charset=utf-8");
    return true;
}

/// The JSON twin of `refuse_unsafe_device_id` for `/api` and `/api/v1` routes: the same floor,
/// answered with a 400 A4 envelope whose message is the static `Invalid device id.` (the
/// `X-Correlation-Id` header is reused when the handler already set one). Call it right after the
/// id is read from the path, query or body, before the permission check and before any audit
/// write; it writes no audit row. Never put request data in the message.
[[nodiscard]] inline bool refuse_unsafe_device_id_a4(httplib::Response& res, const std::string& id) {
    if (auth::agent_id_is_audit_safe(id))
        return false;
    res.status = 400;
    res.set_content(a4_error(res, "Invalid device id."), "application/json");
    return true;
}

/// The policy-id twin of `refuse_unsafe_device_id_a4`, for `GET /api/compliance/{policy_id}`
/// (#4041): the id reaches `target_id` on the view row, and the decoded path reaches the detail
/// of the service-scoped denial row, so it clears the same floor (`auth::agent_id_is_audit_safe`:
/// no byte below `0x20`, at most 256 bytes) with the static message `Invalid policy id.`. Call it
/// FIRST, before the service-scoped deny, the read gate and any audit write; it writes no audit
/// row. Never put request data in the message.
[[nodiscard]] inline bool refuse_unsafe_policy_id_a4(httplib::Response& res,
                                                     const std::string& id) {
    if (auth::agent_id_is_audit_safe(id))
        return false;
    res.status = 400;
    res.set_content(a4_error(res, "Invalid policy id."), "application/json");
    return true;
}

/// The tag-key twin of `refuse_unsafe_device_id_a4`: the key reaches `target_id` (`agent_id:key`)
/// on every tag audit row, so a key over 64 bytes or with a byte below `0x20`
/// (`auth::tag_key_is_audit_safe`) answers 400 with the static message `Invalid tag key.`. A size
/// and control-byte check only, never the key charset, so a delete route still reaches a stored
/// key `TagStore::validate_key` would refuse. Call it right after the key is read, before the
/// service-tag guard, the permission check and any audit write; it writes no audit row.
[[nodiscard]] inline bool refuse_unsafe_tag_key_a4(httplib::Response& res, const std::string& key) {
    if (auth::tag_key_is_audit_safe(key))
        return false;
    res.status = 400;
    res.set_content(a4_error(res, "Invalid tag key."), "application/json");
    return true;
}

} // namespace yuzu::server::detail
