#pragma once

/// @file outbound_pack_routes.hpp
/// `/api/v1/outbound/packs`: the stored versions of request packs (`GET /api/v1/outbound/packs`),
/// one version with its definitions (`GET .../packs/{id}`), the exact bytes of one version
/// (`GET .../packs/{id}/content`, an attachment) and the import of a pack file (`POST
/// /api/v1/outbound/packs?sha256=<64 hex>&origin=<text>`, the file as the raw body). The MCP twins
/// of the first two reads are in mcp_tools_outbound_packs.cpp; the content and the import have no
/// MCP twin. The views, the import checks and the error and audit texts are in
/// outbound_pack_admin.hpp.
///
/// GATE of a read, in order: `Cache-Control: no-store, private`, `Vary` and the correlation id; an
/// unwired gate or read answers 503; `auth_fn`; `perm_fn` for `OutboundPack:Read`; then the read.
/// Nothing is read before the gates pass. A read changes nothing; a successful read writes no
/// audit row, and a caller refused `OutboundPack:Read` gets the permission gate's usual row.
/// A path id that is 0, or whose digits do not fit a 64-bit integer, answers 404 as an unknown id
/// does. Read errors are the A4 envelope, with `error.reason` from `pack_read_error_name`; the 503
/// of an unwired gate or read has no reason and no retry hint. A damaged version answers its error
/// and never its bytes. A version whose bytes the pack parser refuses is shown (`readable`
/// false) and served.
///
/// GATE of the import, in order: the headers as above; an unwired gate or seam answers 503 (the
/// reads are unaffected); `auth_fn`; a service-scoped token, an engine session and an MCP-tier
/// token are each refused with their own audit reason (`rest_admin_session_denials.hpp`); `perm_fn`
/// for `OutboundPack:Write`; `admin_fn`, the shared administrator decision (a custom role holding
/// the securable is still refused; an administrator who holds the role only through a group is
/// refused; a decision that cannot be made is a 503); the same-site rule for a cookie session; MFA
/// step-up (`step_up_fn`, and the central stage is the enforcement); the content type
/// (`application/octet-stream` or `application/json`, else 415); `check_pack_import` (the body's
/// size, `sha256`, `origin`, the digest, the parser, the name, all before the database); `admin_fn`
/// once more, so a demotion during the checks is refused; the `attempted` audit row; `import_fn`;
/// the result row.
///
/// AUDIT of the import, action `outbound.pack.import`, target `OutboundPack`: every refusal writes
/// one row (`denied` for a caller's fault, `failure` otherwise), whose detail starts with `cid=`
/// and names the reason, and for a digest mismatch both digests, for a clash the stored digest, and
/// for a pack the parser refused its code and place; never a value of the file. The `attempted` row
/// is written before the store is asked, and a failure to write it answers 503 with nothing
/// stored. The result row is `success` (201 with `Location` for a new version, 200 with
/// `already_stored` true for the same bytes) or the refusal row. A lost result row keeps the 2xx,
/// sets `Sec-Audit-Failed` and `audit_persisted: false`; an `attempted` row with no result row
/// means the outcome was not recorded. Caller text in a detail passes `audit_token`.
/// Imported packs are not used by any request or connection.

#include <functional>
#include <optional>
#include <string>

#include <httplib.h>
#include <yuzu/server/auth.hpp>

#include "audited_write.hpp" // WriteGate
#include "http_route_sink.hpp"
#include "outbound_pack_admin.hpp"
#include "revocation_source_service.hpp" // revocation_source::AdminDecision

namespace yuzu::server {

class OutboundPackRoutes {
public:
    using AuthFn =
        std::function<std::optional<auth::Session>(const httplib::Request&, httplib::Response&)>;
    /// The auditing permission gate (`require_permission`): writes 401/403/503 and returns false.
    using PermFn =
        std::function<bool(const httplib::Request&, httplib::Response&,
                           const std::string& securable_type, const std::string& operation)>;

    using AuditFn = std::function<bool(const httplib::Request&, const std::string& action,
                                       const std::string& result, const std::string& target_type,
                                       const std::string& target_id, const std::string& detail)>;
    /// The MFA step-up gate: writes 401 and returns false when an enrolled caller's proof is
    /// stale. Empty = pass-through (a test seam; server.cpp always wires the shared closure).
    using StepUpFn = std::function<bool(const httplib::Request&, httplib::Response&,
                                        const auth::Session&, const std::string& action_label)>;
    /// The administrator decision for the session; `is_write` selects the regime re-check.
    using AdminFn =
        std::function<revocation_source::AdminDecision(const auth::Session&, bool is_write)>;
    /// Counts a service-scoped token's refusal under the securable; optional.
    using ServiceScopeDeniedFn = std::function<void(const std::string& permission)>;

    struct Deps {
        AuthFn auth_fn;
        PermFn perm_fn;
        /// The two reads of the pack store. An empty function answers 503.
        outbound::PackReads reads;
        /// The import's own seams. An empty `audit_fn`, `admin_fn` or `import_fn` answers 503 on
        /// the POST alone.
        AuditFn audit_fn;
        AdminFn admin_fn;
        /// Same-site gate of the import.
        WriteGate write_gate;
        StepUpFn step_up_fn;
        ServiceScopeDeniedFn service_scope_denied_fn;
        /// Stores a checked file (`OutboundPackStore::import_pack`, wired in server.cpp).
        outbound::PackImportFn import_fn;
    };

    /// Production overload - wraps `httplib::Server&` in an HttplibRouteSink.
    void register_routes(httplib::Server& svr, Deps deps);

    /// Sink-based overload - used by tests (tests/unit/server/test_route_sink.hpp).
    void register_routes(HttpRouteSink& sink, Deps deps);

private:
    Deps deps_;
};

} // namespace yuzu::server
