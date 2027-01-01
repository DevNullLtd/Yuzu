#pragma once

/// @file schedule_routes.hpp
/// Extracted from server.cpp's inline registrations onto the HttpRouteSink
/// seam (#2542 PR-8) — the 4-route Schedules API: operator-authored
/// recurring `InstructionSchedule` rows (once/daily/weekly/monthly +
/// interval_minutes), fired unattended by `ScheduleRunner::tick()` with NO
/// per-fire operator session in the loop — see the H-01 note below. One
/// owning store (`ScheduleEngine`), genuinely cohesive — matching
/// `custom_properties_routes`'/`result_set_routes`' single-subsystem
/// grouping precedent rather than `dashboard_api_routes`'s explicitly-
/// heterogeneous one. Every handler body is copied verbatim from
/// server.cpp; the changes are the receiver (`web_server_->` -> `sink.`),
/// the gate closure (`require_permission` -> `deps.perm_fn`), the post-gate
/// session lookup (`auth_routes_->resolve_session` ->
/// `deps.resolve_session_fn` — see below), the audit call
/// (`audit_log(...)` -> `deps.audit_fn(...)`), and the member access
/// (`schedule_engine_.` -> `deps.schedule_engine->`). `Deps::AuditFn` (like
/// every other #2542 module's) takes all 6 positional arguments with no
/// defaults — the DELETE and POST-enable routes' original `audit_log` calls
/// were 5-arg (relying on `AuthRoutes::audit_log`'s defaulted `detail = {}`);
/// this move makes both 6-arg with an explicit `""` for `detail`, same
/// observable behaviour, no default to lean on at the closure boundary (the
/// same class of fix — a defaulted method-call arg becoming mandatory at
/// the closure boundary — appears in `result_set_routes.hpp` for
/// `DenyServiceScopedFn`'s `target_id`, not this file's `AuditFn` `detail`).
///
/// CREATE-ONLY (PR1.5a, preserved from the pre-#2542 file this extraction
/// folds in): this module's POST `/api/schedules` handler is the only
/// place a schedule's `parameters` (`schedule_params_parsers.hpp`) are ever
/// written. They are immutable after creation — there is no update route,
/// and none should be added here without a deliberate design pass
/// (`parameters` feed p8's plan hash, so an in-place mutation path needs
/// its own re-validation and audit story). Changing a schedule's
/// parameters today means delete-and-recreate.
///
/// PRE-EXISTING PARTIAL EXTRACTION FOLDED IN: `handle_create_schedule` and
/// `parse_schedule_enabled` used to live in this same file as a narrower,
/// interim extraction (PR #1806, H-01) — the create-route's whole body, and
/// the enable-route's body-parsing helper only, each still invoked from an
/// inline server.cpp lambda (`web_server_->Post(...)` / `web_server_->
/// Post(.../enable, ...)`). This PR-8 pass folds `handle_create_schedule`'s
/// logic directly into `register_schedule_routes`'s POST `/api/schedules`
/// handler — its `AuthRoutes&` parameter is replaced by `deps.perm_fn` /
/// `deps.resolve_session_fn` / `deps.audit_fn`, matching every other #2542
/// module's convention (no other extracted module threads a raw
/// `AuthRoutes*` through Deps) — and retires the free function; every
/// assertion the interim extraction's direct-call tests made is preserved
/// in `test_schedule_routes.cpp`, now driven through `TestRouteSink`
/// instead of calling a bare function. `parse_schedule_enabled` stays a
/// standalone free function — it takes no Deps at all (pure body parsing,
/// no session/permission/store dependency) — and keeps its own direct unit
/// coverage unchanged.
///
/// `resolve_session_fn`: routes call `AuthRoutes::resolve_session` directly,
/// rather than `require_auth`/the hoisted `auth_fn`'s
/// `(req,res)->optional<Session>` shape (which gates and writes a 401 on
/// failure). `resolve_session` takes ONLY `req` (no `res`) and is used
/// strictly as a post-gate "who is calling" lookup, after
/// `perm_fn`/`require_permission` above it has already proven a valid
/// session exists — see `auth_routes.hpp`'s own doc comment on the method.
/// This closure is shared with PR-7's `instruction_routes.cpp`/
/// `execution_routes.cpp` (hoisted once, alongside `auth_fn`/`perm_fn`/
/// `audit_fn`, in server.cpp's shared closure block at `start_web_server()`
/// time) — no module-local closure is defined here.
///
/// KNOWN GAP (#4131, pre-existing, confirmed byte-identical on origin/dev
/// before this extraction): the create route calls this closure a SECOND
/// time, independent of `perm_fn`'s own internal session resolution used for
/// the gate check. On `nullopt` (a concurrent session eviction, or a
/// Postgres session-store brownout), `created_by` silently stays `""`
/// rather than failing closed — and `""` can never match a real username,
/// so the owner-scoped DELETE/enable routes below can never reach that row
/// again, and (under RBAC legacy-open) it still arms and fires unattended
/// forever with no kill switch. Not fixed by this mechanical move; see
/// #4131 for the real remedy.
///
/// Routes (4) — gate in parens, all backed by `deps.schedule_engine` (null
/// -> 503 on every route; no `is_open()` check anywhere in this module —
/// matches the pre-extraction inline code exactly, unlike
/// `custom_properties_routes`'s `CustomPropertiesStore`, which does check
/// it):
///   GET    /api/schedules              (perm_fn Schedule:Read)
///   POST   /api/schedules              (perm_fn Schedule:Write AND
///                                        Execution:Execute — both required,
///                                        H-01 #1806)
///   DELETE /api/schedules/:id          (perm_fn Schedule:Delete;
///                                        owner-scoped delete via
///                                        created_by — M-01 #1806)
///   POST   /api/schedules/:id/enable   (perm_fn Schedule:Write always,
///                                        PLUS Execution:Execute iff the
///                                        parsed body requests enabled=true
///                                        — H-01; owner-scoped — M-01)
///
/// AUDIT BEHAVIOUR: GET is unaudited (pure read). Each write route audits an
/// actual state change as `success` (`schedule.create`, `schedule.delete`,
/// `schedule.enable`/`schedule.disable`) and only then answers 2xx. A path id
/// containing a NUL, control or DEL byte is refused with 400 and a `denied`
/// row (`invalid_schedule_id`). A store failure answers 503 with a `failure`
/// row (`store_error`). A create whose parameters hold a malformed secret reference, or name a
/// definition that does not exist, is refused 400 with a `denied` row; one whose parameters
/// cannot be checked (a definition store fault, parameters that do not decode, an unwired lookup)
/// is refused 503 with a `failure` row. A nonexistent-or-wrong-owner id stays unaudited and
/// answers 404 for enable/disable and 200 `{"deleted":false}` for delete, so
/// ids cannot be probed across owners. A body or parameter-validation 400 on
/// create stays unaudited.
///
/// SERVICE-SCOPED TOKEN NOTE (guardian-confinement-2298, retired dead
/// code): server.cpp's inline routes used to carry an explicit
/// `deny_service_scoped_schedule()` call on each of these 4 routes; PR 3
/// ("the flip") made every one of them provably dead — `require_permission`
/// above already denies any service-scoped token outright for
/// `(Schedule, *)`/`(Execution, Execute)` (`kServiceScopeGlobalSafe` is
/// compile-time-empty for both), so a service-scoped session can never
/// reach the deny call. All 4 were retired #3290 Phase 2 bucket 1a — this
/// move carries no such call forward (there was none left to carry). The
/// observable 403-for-a-service-scoped-token behaviour is still directly
/// pinned by this module's PG-backed test coverage, now produced by
/// `perm_fn`/`require_permission` alone.

#include "command_capability.hpp"
#include "dispatch_denial.hpp"

#include <yuzu/metrics.hpp>
#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace yuzu::server {
class HttpRouteSink;
class ScheduleEngine;
} // namespace yuzu::server

namespace yuzu::server::schedule {

/// What the server wiring found for the definition a schedule names: the definition itself, and the
/// catalogue row of its (plugin, action).
struct ScheduleDefinitionLookup {
    enum class Result : std::uint8_t {
        kFound,      ///< the definition exists
        kAbsent,     ///< the store answered: no such definition
        kStoreFault, ///< the store could not answer
    };
    Result result{Result::kStoreFault};
    /// The row of the definition's (plugin, action); empty when the catalogue holds no such pair.
    std::optional<CommandCapability> capability;
};
using DefinitionLookupFn = std::function<ScheduleDefinitionLookup(const std::string& definition_id)>;

/// The decision `POST /api/schedules` takes on a schedule's canonical parameters before anything
/// is stored (ADR-3011): a value typed into a secret-reference field is stored nowhere unless it
/// is a well-formed reference.
struct ScheduleReferenceDecision {
    enum class Verdict : std::uint8_t {
        kAdmit,       ///< nothing to refuse: store the schedule
        kRefused,     ///< 400: `denial` names the reason; none = parameters that cannot be judged
        kUnavailable, ///< 503: the parameters could not be checked
    };
    Verdict verdict{Verdict::kUnavailable};
    std::optional<detail::DispatchDenial> denial;
    std::string plugin, action; ///< the definition's pair, set with `denial`
};

/// The ONE copy of the schedule-create rule, over the lookup results:
///   * no lookup wired                                 -> kUnavailable (fail closed);
///   * parameters that do not decode (`decode_arming_parameters`, the conversion the runner uses
///     before its arming check)                        -> kUnavailable;
///   * no parameters                                   -> kAdmit (nothing to judge);
///   * definition store cannot answer                  -> kUnavailable;
///   * definition absent                               -> kRefused, no denial (parameters that
///     cannot be judged are not stored);
///   * the pair is not in the catalogue, or its row declares no `secret_param` -> kAdmit;
///   * otherwise `secret_reference_refusal` decides    -> kRefused with its denial.
[[nodiscard]] ScheduleReferenceDecision
decide_schedule_reference(const std::string& parameter_values, const std::string& definition_id,
                          const DefinitionLookupFn& lookup);

/// Construction deps for `register_schedule_routes`. Every closure/pointer
/// is bound once at start_web_server() time in server.cpp and never
/// reseated.
struct Deps {
    using PermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                       const std::string&, const std::string&)>;
    /// Wraps `AuthRoutes::resolve_session` — see this file's header comment
    /// for why this differs from `auth_fn`'s shape, and for the closure's
    /// shared ownership with PR-7's instruction/execution modules.
    using ResolveSessionFn = std::function<std::optional<auth::Session>(const httplib::Request&)>;
    /// Bool-returning audit contract, same shape as
    /// `custom_properties::Deps::AuditFn` / `result_set::Deps::AuditFn` —
    /// server.cpp's hoisted `audit_fn` closure. This module's callers do
    /// NOT act on a `false` return (matches the original inline code's
    /// `(void)audit_log(...)` discards — preserved, not hardened, by this
    /// move).
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;

    PermFn perm_fn;
    ResolveSessionFn resolve_session_fn;
    AuditFn audit_fn;
    /// `ServerImpl::schedule_engine_`. Null -> every route answers 503
    /// without touching it.
    ScheduleEngine* schedule_engine{nullptr};
    /// Resolves the definition a new schedule names, for `decide_schedule_reference`. Unset ->
    /// create answers 503 (fail closed, never "no check").
    DefinitionLookupFn secret_ref_lookup_fn;
    /// Counts `yuzu_server_dispatch_target_rejected_total{route="schedule",reason="param_key_invalid"}`.
    /// Null -> not counted.
    yuzu::MetricsRegistry* metrics{nullptr};
};

/// Register all 4 Schedules API routes against `sink`.
void register_schedule_routes(HttpRouteSink& sink, Deps deps);

/// Parses the `enabled` field of a `POST /api/schedules/{id}/enable` body (#4644 made it strict).
/// Accepts a JSON boolean, the integers 0 / 1 or the exact strings "true" / "false" (the last
/// keeps the disable kill switch reachable for text-encoding clients); a missing key or a BLANK (empty or
/// whitespace-only) body defaults to `true` (disable is an explicit opt-in, never inferred from
/// absence). Anything else returns nullopt and
/// the route answers 400 without arming or changing the schedule: any other string (`"True"`,
/// `"0"`, empty), another number, null, an array or object,
/// or a body that is truncated / not a JSON object. `{"enabled":0}` used to ARM the schedule.
/// A real JSON boolean once fell through to the "absent" default (`{"enabled": false}` computed
/// `true`), defeating the disable-always-reachable kill switch (H-01, #1806); the boolean arm
/// stays first for that reason.
[[nodiscard]] std::optional<bool> parse_schedule_enabled(const std::string& body);

} // namespace yuzu::server::schedule
