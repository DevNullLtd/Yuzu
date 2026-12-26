#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include <yuzu/log_token.hpp>
#include <yuzu/server/auth_db.hpp>

#include "utf8_sanitize.hpp" // the ONE strict-UTF-8 definition (sanitize_utf8_strict), pure header

/// @file rbac_assignable_principal.hpp
/// The ONE validator for the `principal_id` of the A2 global human role-assignment surface:
/// `POST /api/v1/rbac/roles/{name}/assignments`, both `DELETE` forms of that route, and the MCP
/// twins `assign_rbac_role` / `unassign_rbac_role`. Sibling of `rbac_assignable_roles.hpp`, which
/// owns the matching closed ROLE list. The four-eyes account-to-person mapping reuses it for the
/// accounts that may carry a hand-set person (`is_mappable_principal`, account_person_types.hpp;
/// `/api/v1/account-persons` and its MCP twins), so the two surfaces accept the same ids.
///
/// THE RULE: a principal id is assignable iff it is EITHER
///   - a strict local username (`is_valid_username`: `[A-Za-z0-9._-]`, 1-64 bytes), OR
///   - an exact LOWER-CASE `oidc:` or `saml:` prefixed id, with a non-empty remainder, that
///     passes `is_valid_principal` (no control byte or DEL, no space, `;`, `=`, `\`, quote or
///     backtick, at most 255 bytes) AND is well-formed UTF-8 (the strict definition PostgreSQL
///     accepts: no overlong form, surrogate, truncated sequence or lone continuation byte).
/// Everything else is refused: `engine:` (an engine identity is granted only under
/// `principal_type="engine"`, never as a human `user` row), `ad:` (no sign-in path mints it), and
/// every upper- or mixed-case prefix (`Engine:x`, `OIDC:x`). `is_valid_principal` alone is NOT
/// enough: it accepts `engine:` and `ad:` and matches the prefix case-insensitively, while
/// `RbacStore::validate_assignment`'s engine check is case-sensitive, so a case variant would
/// slip past it as a shadow `user` row.
///
/// The UTF-8 rule is here, not left to the database: a TEXT bind of an invalid byte sequence
/// fails in PostgreSQL (SQLSTATE 22021), which the routes report as a retryable 503 store fault.
/// A malformed id is a caller mistake and must answer 400. The byte limit is unchanged (bytes,
/// not characters), so a 255-byte multi-byte id is still accepted.
///
/// WHY: the principal a signed-in SSO operator carries (and mints API tokens as) is its
/// `oidc:`/`saml:` id, so a fleet-wide grant to that person must address that exact string.
/// A local username can never contain `:`, so the two families cannot collide.
///
/// The check is the shape of the id only. It proves nothing about whether the principal exists,
/// is still in the identity provider's group, or is provisioned (`target_provisioned` in the
/// audit detail reports that, three-state).
///
/// EXTEND this, never fork it: the REST routes and the MCP twins must agree on one definition,
/// exactly as they agree on `rbac_assignable_roles.hpp`. An id that passes here may still carry
/// bytes a log line or an audit row must not embed raw: every embed of a caller-supplied id
/// goes through `audit_token` / `log_token` (web_utils.hpp), including on the refusal path.
/// An id used as an audit row's `target_id` goes through `rbac_audit_target` below, which adds a
/// length bound: the DELETE path form accepts a stored plain id of any length up to the URI cap,
/// and `target_id` sits under a btree index that refuses a key of about 2.7 KB, which would fail
/// the audit write after the removal had committed.
namespace yuzu::server {

/// Longest slice of a caller-supplied principal id that an audit row's `target_id` carries.
inline constexpr std::size_t kRbacAuditTargetMaxBytes = 256;

/// The audit `target_id` for a principal id: `log_token` of the id when it is at most
/// `kRbacAuditTargetMaxBytes`, else `log_token` of its first `kRbacAuditTargetMaxBytes` bytes
/// followed by `...len=<full byte length>`. An id at or under the bound is therefore unchanged
/// (`audit_token` and this function agree on it). The result is always valid UTF-8: a cut inside a
/// multi-byte sequence is mapped to `_` by `log_token`. EXTEND this, never inline a second copy:
/// every audit row of the A2 assign/unassign surface (REST and MCP, denied and success) uses it,
/// and so do the account-to-person mapping's rows.
[[nodiscard]] inline std::string rbac_audit_target(std::string_view principal_id) {
    if (principal_id.size() <= kRbacAuditTargetMaxBytes)
        return ::yuzu::log_token(principal_id);
    return ::yuzu::log_token(principal_id.substr(0, kRbacAuditTargetMaxBytes)) +
           "...len=" + std::to_string(principal_id.size());
}

/// True iff `principal_id` may be the target of an A2 assign or unassign. See the file comment.
[[nodiscard]] inline bool is_rbac_assignable_principal(const std::string& principal_id) {
    constexpr std::string_view kOidc = "oidc:";
    constexpr std::string_view kSaml = "saml:";
    const std::string_view id = principal_id;
    for (const auto prefix : {kOidc, kSaml}) {
        if (id.starts_with(prefix)) {
            return id.size() > prefix.size() && is_valid_principal(principal_id) &&
                   sanitize_utf8_strict(id) == id;
        }
    }
    return is_valid_username(principal_id);
}

} // namespace yuzu::server
