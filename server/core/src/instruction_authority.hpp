#pragma once

/// @file instruction_authority.hpp
/// The request principal's authority over ONE instruction id, shared by every surface that stores
/// a policy fragment (`POST /api/policy-fragments`, `POST /api/product-packs`). A fragment's
/// check / postCheck / fix instruction later runs through the evaluator as the SYSTEM caller, so
/// per-action RBAC, the `ExecuteGate` and per-device visibility are not consulted at fire time.
/// The closure resolves the instruction id to its (plugin, action), runs the SHARED
/// `authorize_dispatch` dry run for the request's principal as a NON-system caller, and reports
/// the pair it resolved. server.cpp defines it ONCE and hands the same closure to every storing
/// surface; an unwired closure REFUSES (fail closed). A new route that stores a fragment must take
/// this closure and pass the resulting pairs to `PolicyStore::create_fragment`, which has no
/// default for them.
///
/// The pair is TWO fields, `plugin` and `action`, never one joined string: both parts may contain
/// '.', so `("a.b","c")` and `("a","b.c")` would join to the same text.

#include "authz_model.hpp"

#include <httplib.h>

#include <functional>
#include <string>

namespace yuzu::server {

struct InstructionAuthority {
    bool ok{false};
    int status{403};     ///< HTTP status to answer when !ok (400 unknown, 401, 403 refused, 503)
    std::string message; ///< operator-facing refusal text when !ok
    std::string plugin;  ///< the plugin the instruction id resolved to (when ok)
    std::string action;  ///< the action the instruction id resolved to (when ok)
};

using AuthorizeInstructionFn =
    std::function<InstructionAuthority(const httplib::Request&, const std::string& instruction_id)>;

/// The devices the request's principal may execute on (`derive_exec_visible`, through the same
/// `derive_dispatch_caller` the closure above uses). `nullopt` means unfiltered and present-empty
/// means none; a request with no principal resolves to NONE. An UNWIRED function must never be
/// read as unfiltered: the operator remediation route substitutes `authz::deny_all()` for it.
using CallerVisibleFn = std::function<authz::VisibleSet(const httplib::Request&)>;

} // namespace yuzu::server
