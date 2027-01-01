#pragma once

/// @file tag_routes.hpp
/// Extracted from server.cpp's inline registrations onto the HttpRouteSink
/// seam (#2542 PR-11) — the 4-route Tags API: free-form + structured
/// per-agent device tags (`docs/asset-tagging-guide.md`) over `TagStore`.
/// Every handler body is copied verbatim from server.cpp; the changes are
/// the receiver (`web_server_->` -> `sink.`), the gate closures
/// (`require_permission`/`require_auth`/`require_scoped_permission` ->
/// `deps.perm_fn`/`deps.auth_fn`/`deps.scoped_perm_fn`), the member access
/// (`tag_store_.` -> `deps.store->`), the audit call (`audit_log(...)` ->
/// `deps.audit_fn(...)`), and the one `ServerImpl`-member side-effect call
/// (`push_asset_tags_to_agent(...)` -> `deps.push_asset_tags_to_agent_fn(...)`).
///
/// `fleet_read_fn` / `deny_service_scoped_fn` serve POST /query only: it is the
/// admit-then-filter list read (see "Routes" below). They are the same two
/// closures `data_inventory::Deps` takes, wired from the same server.cpp lambdas.
///
/// NEW DEPS FIELD — `deny_service_scoped_tag_mutation_fn`. Wraps
/// `AuthRoutes::deny_service_scoped_service_tag_mutation` (#3289) — a
/// service-scoped token must not rewrite/delete its own cohort's `service`
/// tag and move an agent out of (or a different agent into) its own
/// confinement (the tag-write TOCTOU `require_scoped_permission`'s service
/// branch has on its own — see `AuthRoutes`'s doc comment on the wrapped
/// method for the full rationale). Called BEFORE `deps.scoped_perm_fn`,
/// right after the key is parsed/normalized, on both POST /set and
/// POST /delete — value-blind by design, never a membership oracle.
///
/// `kCategoryKeys` / `kTagDbErrorPrefix` (tag_store.hpp) and
/// `TagStore::validate_key` / `extract_json_string` (json_extract.hpp) are
/// used directly — none of the 4 handlers' use of them touches `ServerImpl`
/// state, so no `Deps` closure wraps them.
///
/// Routes (4) — gate in parens, all backed by `deps.store`
/// (`TagStore`; GET checks `!store || !store->is_open()`. The 3 POST
/// routes check ONLY `!store`, never `is_open()` — matches the
/// pre-extraction inline code's per-route asymmetry exactly):
///   GET  /api/tags         (perm_fn Tag:Read)
///   POST /api/tags/set     (auth_fn, then deny_service_scoped_tag_mutation_fn,
///                            then scoped_perm_fn Tag:Write agent_id)
///   POST /api/tags/delete  (auth_fn, then deny_service_scoped_tag_mutation_fn,
///                            then scoped_perm_fn Tag:Delete agent_id)
///   POST /api/tags/query   (deny_service_scoped_fn, then fleet_read_fn Tag:Read
///                            as the SOLE gate; the id list is filtered through
///                            `authz::in_scope`)
///
/// #3289/K-04/CDX-R4-08: /set and /delete gate on PER-TARGET
/// `require_scoped_permission`, never a bare global `require_permission` —
/// the old global `Tag:Write` gate admitted a service-scoped token with no
/// target check, letting it rewrite the `service` tag on an out-of-scope
/// agent and escape its own dispatch confinement. GET stays on the global
/// `Tag:Read` check (a single-agent read, not a mutation). POST /query is
/// different: it answers "which agents carry this tag" for the whole fleet, so
/// it is an admit-then-filter list read. The fleet-read gate admits a holder of
/// a global grant (unfiltered) or of a group-scoped grant (filtered to the
/// agents inside its management-group subtree), and `perm_fn` is never stacked
/// with it: a global-only `perm_fn` would refuse the group-scoped holder the
/// gate admits. A service-scoped token is refused first, as before. The gate
/// fails closed with a 503 for every non-engine caller while the
/// management-group store is not open, and when its own authority read degrades.
///
/// AUDIT ASYMMETRY (preserved verbatim, not a defect introduced by this
/// move): GET is UNAUDITED (a pure read), and so is a served POST /query (no row
/// on success); only a service-scoped refusal of POST /query is audited, as
/// `tag.query.access_denied` (written by `deny_service_scoped_fn`; the
/// fleet-read gate's own denial is the gate's, not a row of this module). POST /set audits
/// a store-level write failure (`"tag.set"`/`"failure"`, distinguishing a
/// `kTagDbErrorPrefix`-prefixed DB error -> 503 from a caller/validation
/// error -> 400) and a genuine success (`"tag.set"`/`"success"`); its own
/// early body-validation 400s (`agent_id`/`key` required, invalid key) are
/// unaudited. POST /delete audits a store-level degrade
/// (`"tag.delete"`/`"failure"`) and every resolved outcome past that point
/// (`"tag.delete"`/`"success"` or `"not_found"`, matching whether a row was
/// actually deleted); its own early body-validation 400 is unaudited. This
/// is the pre-existing server.cpp behaviour, copied as-is; it is not this
/// extraction's place to change it.
///
/// `deps.audit_fn` (a `std::function`) has no default arguments, unlike the
/// `ServerImpl::audit_log` member it replaces (`detail = {}`) — matching
/// every other #2542 module's convention. POST /delete's two original
/// `audit_log` calls were 5-arg (relying on that default); this move makes
/// both 6-arg with an explicit `""` for `detail`, same observable behaviour.

#include "authz_gates.hpp" // authz::FleetReadGate

#include <yuzu/server/auth_types.hpp>

#include <httplib.h>

#include <functional>
#include <optional>
#include <string>

namespace yuzu::server {
class HttpRouteSink;
class TagStore;
} // namespace yuzu::server

namespace yuzu::server::tag {

/// Construction deps for `register_tag_routes`. Every closure/pointer is
/// bound once at start_web_server() time in server.cpp and never reseated.
struct Deps {
    using AuthFn = std::function<std::optional<auth::Session>(const httplib::Request&,
                                                               httplib::Response&)>;
    using PermFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                       const std::string&, const std::string&)>;
    /// Per-target authorization gate (wraps `require_scoped_permission`) —
    /// same shape as `custom_properties::Deps::ScopedPermFn`.
    using ScopedPermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation,
                           const std::string& agent_id)>;
    /// Wraps `AuthRoutes::deny_service_scoped_service_tag_mutation` — see
    /// this file's header comment.
    using DenyServiceScopedTagMutationFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& action, const std::string& agent_id,
                           const std::string& key)>;
    /// The shared admit-then-filter gate (`AuthRoutes::require_fleet_read` behind a closure).
    /// Empty = misconfigured call site: POST /query answers 503, never an unrestricted read.
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;
    /// `AuthRoutes::deny_service_scoped_session` (the shared server.cpp closure): true = the
    /// caller must return, a 401 or the 403 is already written and audited. The argument order is
    /// (action, message, target_type, target_id).
    using DenyServiceScopedFn =
        std::function<bool(const httplib::Request&, httplib::Response&, const std::string& action,
                           const std::string& message, const std::string& target_type,
                           const std::string& target_id)>;
    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// Wraps `ServerImpl::push_asset_tags_to_agent`.
    using PushAssetTagsToAgentFn = std::function<void(const std::string& agent_id)>;

    AuthFn auth_fn;
    PermFn perm_fn;
    ScopedPermFn scoped_perm_fn;
    DenyServiceScopedTagMutationFn deny_service_scoped_tag_mutation_fn;
    AuditFn audit_fn;
    PushAssetTagsToAgentFn push_asset_tags_to_agent_fn;
    /// POST /api/tags/query's gates (see the header comment). Placed before `store` so the
    /// existing designated initialisers keep their relative order.
    FleetReadFn fleet_read_fn;
    DenyServiceScopedFn deny_service_scoped_fn;
    /// `ServerImpl::tag_store_`. Null -> every route answers 503 without
    /// touching it; GET additionally checks `is_open()` (see this file's
    /// header comment for the per-route asymmetry).
    TagStore* store{nullptr};
};

/// Register all 4 Tags API routes against `sink`.
void register_tag_routes(HttpRouteSink& sink, Deps deps);

} // namespace yuzu::server::tag
