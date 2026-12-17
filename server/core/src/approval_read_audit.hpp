#pragma once

// The audit row for a REST approval read refused because the read tier (or owner admission) could
// not be decided (#4654 adb-2, co-1). The refusal is a 503 `approval read tier unavailable`; the
// probe that failed writes no row of its own (R6), so the route writes this one, matching what MCP
// writes for the same refusal (`mcp.<tool>`, result `failure`, detail `read tier unavailable;
// <tool>`; mcp_server.cpp, the `write_unavailable` closures of `list_pending_approvals` and
// `get_pending_approval_count`).
//
//   action      approval.read
//   result      failure
//   target      Approval / the ticket id on the single-ticket route, empty otherwise
//   detail      `read tier unavailable; surface=<legacy_list|legacy_count|list|count|detail>`
//
// Set-and-proceed through `detail::try_persist_audit`: a THROWING sink is logged there; a sink
// that returns false is ignored (the bool is discarded here). The 503 is answered either way.
// There is deliberately no cause token: the probe cannot tell an RBAC read that failed from a
// session lookup that found nothing (`TierProbe::kUnavailable` covers both).
//
// ONE helper for every REST site (every refusal site of each route: the admission step-2 refusal
// and, on the list and detail routes, the tier-resolution `nullopt`; the two count routes have only
// the admission site, because a count resolves no tier). A new REST approval read calls it; it
// never builds its own row.

#include "rest_audit.hpp"

#include <httplib.h>

#include <string>
#include <string_view>

namespace yuzu::server {

template <typename AuditFn>
inline void audit_read_tier_unavailable(const AuditFn& audit_fn, const httplib::Request& req,
                                        std::string_view surface,
                                        const std::string& ticket_id = {}) {
    (void)detail::try_persist_audit(audit_fn, req, "approval.read", "failure", "Approval",
                                    ticket_id,
                                    "read tier unavailable; surface=" + std::string(surface));
}

} // namespace yuzu::server
