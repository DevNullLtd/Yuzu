#pragma once

/// @file data_inventory_routes.hpp
/// Extracted from server.cpp's inline registrations onto the HttpRouteSink
/// seam (#2542 PR-11) — the 3-route generic plugin-data Inventory API
/// (Issue 7.17): arbitrary per-agent-per-plugin JSON blobs a plugin last
/// reported (`InventoryStore`, distinct from the daily-sync
/// `SoftwareInventoryStore`/`DeviceInventoryStore` pair — ADR-0016 — and from
/// the `/inventory` dashboard's `InventoryRoutes` class, which reads THOSE
/// two typed stores, not this one). The handler bodies were extracted from
/// server.cpp (receiver `web_server_->` -> `sink.`, member access
/// `inventory_store_.` -> `deps.store->`); since then the gate moved from a plain permission
/// check onto the fleet-read gate (see GATE) and the store reads take the scope (see CONFINEMENT).
///
/// NAMESPACE: `yuzu::server::data_inventory`, not `yuzu::server::inventory`
/// — deliberately, to avoid colliding with `InventoryDeviceRow` (`inventory_types.hpp`) /
/// `InventoryRoutes` (`inventory_routes.hpp`) etc., which live directly in
/// `yuzu::server` (no nested `inventory` namespace of its own) and back the
/// unrelated `/inventory` dashboard page.
///
/// Routes (3), all backed by `deps.store` (`InventoryStore`, null or `!is_open()` -> 503 on
/// every route, matching the pre-extraction inline code's guard exactly):
///   GET  /api/inventory/tables            (fleet-read Inventory:Read, scoped)
///   GET  /api/inventory/:agent_id/:plugin (fleet-read Inventory:Read, scoped)
///   POST /api/inventory/query             (fleet-read Inventory:Read, scoped)
///
/// UNAUDITED on success, all 3 (pure reads; matches the pre-extraction inline code, which never
/// called `audit_log` on any of these routes). The one row this module causes is the refusal of
/// a service-scoped token, written by `deps.deny_service_scoped_fn` (action
/// `inventory.generic.access_denied`, target type `Inventory`).
///
/// GATE: each handler runs, in this order, (1) the service-scoped deny closure (a service-scoped
/// token reaches no generic inventory read; a narrowed token would otherwise be ADMITTED by the
/// fleet-read gate, so the deny comes first), (2) the fleet-read gate (admit-then-filter,
/// `Inventory:Read`), (3) the store read with the gate's scope pushed into the query. An unwired
/// closure is a 503, never an unrestricted read. The gate REPLACES a permission check; never stack
/// a `perm_fn` in front of it.
///
/// CONFINEMENT: the scope is the store's `InventoryAgentScope` pushdown, so a device outside the
/// caller's scope reads exactly like one that has reported nothing: the same 404 on the
/// single-record route, no rows on `query`, and `tables` counts only the caller's devices. Wire
/// shapes (`{tables,count}`, `{results,count,...}`), the poison exclusion and the legacy error
/// envelope (no A4 `retry_after_ms` on a store degrade) are unchanged; there is deliberately no
/// `offset` here (the versioned twin pages).
///
/// REQUEST IDS: an `agent_id` or `plugin` (path segment or `query` body) carrying a byte below
/// 0x20, or an `agent_id` over 256 bytes, is a 400 before any store call
/// (`inventory_read::validate_request_ids`). The routes otherwise keep their own request parsing,
/// which is not the versioned twins' (`inventory_model.hpp`).

#include "authz_gates.hpp" // authz::FleetReadGate

#include <httplib.h>

#include <functional>
#include <string>

namespace yuzu::server {
class HttpRouteSink;
class InventoryStore;
} // namespace yuzu::server

namespace yuzu::server::data_inventory {

/// Construction deps for `register_data_inventory_routes`. Every
/// closure/pointer is bound once at start_web_server() time in server.cpp
/// and never reseated.
struct Deps {
    /// The shared admit-then-filter gate (`AuthRoutes::require_fleet_read` behind a closure).
    /// Empty = misconfigured call site: every route answers 503, never an unrestricted read.
    using FleetReadFn =
        std::function<authz::FleetReadGate(const httplib::Request&, httplib::Response&,
                                           const std::string& securable_type,
                                           const std::string& operation)>;
    /// `AuthRoutes::deny_service_scoped_session` (the shared server.cpp closure): true = the
    /// caller must return, a 401 or the 403 is already written and audited. The argument order is
    /// (action, message, target_type, target_id), NOT the versioned helper's.
    using DenyServiceScopedFn =
        std::function<bool(const httplib::Request&, httplib::Response&, const std::string& action,
                           const std::string& message, const std::string& target_type,
                           const std::string& target_id)>;

    // Designated initialisers must follow this order (GCC and MSVC reject a reordered one).
    FleetReadFn fleet_read_fn;
    DenyServiceScopedFn deny_service_scoped_fn;
    /// `ServerImpl::inventory_store_`. Null or `!is_open()` -> every route
    /// answers 503 without touching it.
    InventoryStore* store{nullptr};
};

/// Register all 3 Inventory API routes against `sink`.
void register_data_inventory_routes(HttpRouteSink& sink, Deps deps);

} // namespace yuzu::server::data_inventory
