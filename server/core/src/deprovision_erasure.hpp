#pragma once

/// @file deprovision_erasure.hpp
///
/// The post-deprovision personal-data erasure hook (ADR-0071; Gate 6 comp-4). A deprovision seam
/// (SCIM `active:false` / `DELETE .../Users/{id}` / create-with-`active:false` in
/// `scim_routes.cpp`, and the dashboard `DELETE /api/settings/users/{username}` in
/// `settings_routes.cpp`) calls `run_deprovisioned_hook` ONCE, AFTER its own outcome is decided
/// and committed, with the principal set it resolved through `deprovision_revoke.hpp`
/// (the slug plus every linked `oidc:`/`saml:` principal - each one can key a session, and so a
/// per-operator row such as a /crypto dashboard layout).
///
/// DELIBERATELY OUTSIDE the ADR-2001 revoke chokepoint (`deprovision_revoke.{hpp,cpp}`): the
/// hook is a best-effort side effect and can NEVER change a revoke or deprovision outcome. It
/// runs after the seam has already committed (never on a refused deprovision). It also runs
/// after the post-removal sweep's Refused arms and after a failed `set_active(false)` mirror
/// write of a deactivate, a create-inactive and a DELETE of an active user, where the account is
/// already down; it does NOT run after a failed durable session wipe, a DELETE refused because
/// the resource was reactivated, nor on a replay's Refused arm. It also does not run on three
/// DELETE outcomes that leave the work to someone else: a mapping-delete failure behind a
/// persisted mirror write (the retry converges and runs it then), a conditional delete that
/// matched no row while the mirror reads inactive again (`mapping_delete_raced=true`; the
/// retry converges and runs it then), and an unreadable mirror re-read after a conditional
/// delete that matched no row (`mirror_reread_failed=true`; the retry answers 404 when the row
/// is gone, and the request that removed the row owns the erasure). It returns nothing, it
/// never throws (an exception is caught and logged here), and whatever the callback does on
/// failure it does by logging at warn and counting - never by failing the request. A seam with
/// no hook wired (tests, a server without the consuming store) skips it.
///
/// The callback must never log a principal at info or above (a principal is a username or an
/// IdP identifier - personal data).
///
/// LATENCY: the hook runs SYNCHRONOUSLY on the deprovisioning request's thread, before its
/// response is sent. The /crypto layout erasure is one keyed DELETE per principal, each waiting
/// at most the layout store's 2 s lease bound when the pool is saturated - so a degraded
/// database can add up to 2 s per principal (slug + linked identities) to the deprovision's
/// response time, never a failure. A consumer whose erasure could take longer must not run
/// inline here.
///
/// RESIDUAL (ADR-0071): a layout save already in flight when the erasure runs can re-insert the
/// row after it (the session that made it is being revoked by the same deprovision, but its
/// request may already be past authentication). The remedy is the periodic check documented in
/// docs/user-manual/crypto.md, "Deprovision erasure".

#include <spdlog/spdlog.h>

#include <exception>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::server {

/// Receives the deprovisioned principal set. Best-effort: see the file comment.
using DeprovisionedFn = std::function<void(const std::vector<std::string>& principals)>;

/// Run `fn` (when set) over `principals`, swallowing and logging any exception so a broken
/// erasure can never reach the deprovision's response.
inline void run_deprovisioned_hook(const DeprovisionedFn& fn,
                                   const std::vector<std::string>& principals) noexcept {
    if (!fn || principals.empty())
        return;
    try {
        fn(principals);
    } catch (const std::exception& e) {
        spdlog::warn("deprovision erasure hook threw ({}); the deprovision outcome is unchanged",
                     e.what());
    } catch (...) {
        spdlog::warn("deprovision erasure hook threw a non-standard exception; the deprovision "
                     "outcome is unchanged");
    }
}

/// The reason a seam reports when the erasure's principal SET was incomplete: the linked
/// `oidc:`/`saml:` identities of an already-inactive SCIM user could not be read (a store
/// failure, or an exception), so the erasure covered only the set the sweep resolved and an
/// identity linked since the sweep may keep its row. ERASURE ONLY - the read that failed is not
/// the ADR-2001 revoke's (that one fails closed in `deactivate`), and this report can never
/// change a revoke or request outcome.
inline constexpr std::string_view kErasureLinkReadFailed = "link_read_failed";

/// Receives a closed reason (`kErasureLinkReadFailed`) when a seam ran the erasure on an
/// incomplete principal set. Best-effort like the erasure itself; must never log a principal.
using ErasureDegradedFn = std::function<void(std::string_view reason)>;

/// Run `fn` (when set) with `reason`, swallowing any exception (as `run_deprovisioned_hook`).
inline void run_erasure_degraded_hook(const ErasureDegradedFn& fn,
                                      std::string_view reason) noexcept {
    if (!fn)
        return;
    try {
        fn(reason);
    } catch (...) {
        spdlog::warn("deprovision erasure degrade hook threw; the deprovision outcome is "
                     "unchanged");
    }
}

} // namespace yuzu::server
