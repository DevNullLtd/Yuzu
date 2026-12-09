#pragma once

/// @file token_issuance_gate.hpp
/// The pre-lock principal-state gate for API-token issuance. `ApiTokenStore` calls the
/// installed gate (`set_issuance_gate`) before it opens the issuance transaction and refuses to
/// mint (or rotate into) a credential for a principal the gate does not admit.
///
/// What it decides: an SSO principal (`oidc:<iss>#<sub>` / `saml:<entity_id>#<name_id>`) that
/// is linked to a SCIM resource is admitted only while that resource is ACTIVE. A deactivated
/// resource and an ORPHANED link (the SCIM resource row was hard-DELETEd, the link row was not
/// cascaded) both refuse, until the person signs in again and the deny-at-login check in
/// `/auth/callback` re-evaluates the link. No SCIM link, a non-SSO principal (a local account,
/// an engine principal) and an absent SCIM store all admit: this gate only ever REFUSES, it
/// widens nothing, and it does not touch ADR-2001's D1 carve-out (a SCIM slug elevated to
/// administrator outside SCIM is still not auto-revoked; it is a local-style principal here).
///
/// Reads run BEFORE the store's transaction and hold no lease across the call (ADR-2001 §3:
/// never hold one store's pool lease while calling another). The decision is therefore a
/// snapshot; exactness against a concurrent revoke comes from the store's under-lock recheck of
/// the caller's own token row, not from this gate.
///
/// EXTEND `decide_issuance` / `verdict_for_link_state`; do not add a second admission rule at a
/// route. The wiring in `server.cpp` and the store-side call are pinned by
/// `tests/test_token_issuance_tripwire.py`.

#include <optional>
#include <string>

#include <yuzu/server/scim_store.hpp>

#include "token_issuance_caller.hpp" // IssuanceVerdict, IssuanceGateFn

namespace yuzu::server {

/// Pure mapping from a link-state read to a verdict. OUTER nullopt -> kUnavailable; no link ->
/// kAdmit; active link -> kAdmit; inactive or orphaned -> kRefused.
[[nodiscard]] IssuanceVerdict
verdict_for_link_state(const std::optional<LinkedResourceState>& state);

/// The production gate body: non-SSO principal -> kAdmit; null `scim` -> kAdmit; otherwise
/// `verdict_for_link_state(scim->linked_resource_active_for_principal(principal_id))`.
[[nodiscard]] IssuanceVerdict decide_issuance(const ScimStore* scim, const std::string& principal_id);

} // namespace yuzu::server
