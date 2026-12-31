#pragma once

/// @file token_issuance_caller.hpp
/// Who is asking `ApiTokenStore` to issue a credential (`create_token_for` /
/// `rotate_token_for`). The store re-checks a BEARER caller's own token row
/// under the principal's advisory lock (the lock `revoke_for_principal` takes),
/// so a token that another replica has just revoked but this replica still
/// holds in its 60 s validate cache cannot mint or rotate a successor.
///
/// Three kinds:
///   - interactive: a cookie session (local / oidc / saml). There is no token row to
///     recheck; the store applies only the pre-lock principal-state gate. The residual
///     (a browser session another replica has just ended) is documented in
///     docs/auth-architecture.md "Token issuance hardening".
///   - bearer: an API/MCP/engine token session. Carries the token's id; the store reads
///     that row under the lock and refuses unless it is live, owned by the issuing
///     principal and human-kind.
///   - unrecognised: an `auth_source` this build does not know. Always refused.
///
/// EXTEND `from_session_fields`, never construct a caller by hand at a production
/// route: `tests/test_token_issuance_tripwire.py` pins every production issuance
/// site to `IssuanceCaller::from_session_fields(...)`. Reconstructing a caller
/// from a username alone is how a bearer would be presented as interactive.

#include <functional>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::server {

class IssuanceCaller {
public:
    enum class Kind { kInteractive, kBearer, kUnrecognised };

    [[nodiscard]] static IssuanceCaller interactive() { return IssuanceCaller(Kind::kInteractive, {}); }
    [[nodiscard]] static IssuanceCaller bearer(std::string token_id) {
        return IssuanceCaller(Kind::kBearer, std::move(token_id));
    }

    /// Maps the authenticated session's `auth_source` and `api_token_id`
    /// (`auth::Session`) to a caller. A token auth source is a bearer even when
    /// the id is empty: the store refuses an empty bearer id, so a session that
    /// lost its id fails closed instead of being treated as interactive.
    [[nodiscard]] static IssuanceCaller from_session_fields(std::string_view auth_source,
                                                            std::string_view api_token_id) {
        if (auth_source == "api_token" || auth_source == "mcp_token" ||
            auth_source == "engine_token")
            return bearer(std::string(api_token_id));
        if (auth_source == "local" || auth_source == "oidc" || auth_source == "saml")
            return interactive();
        return IssuanceCaller(Kind::kUnrecognised, {});
    }

    [[nodiscard]] Kind kind() const noexcept { return kind_; }
    /// The bearer's own token id; empty for every other kind.
    [[nodiscard]] const std::string& token_id() const noexcept { return token_id_; }

private:
    IssuanceCaller(Kind kind, std::string token_id) : kind_(kind), token_id_(std::move(token_id)) {}

    Kind kind_;
    std::string token_id_;
};

/// The pre-lock principal-state gate's answer (token_issuance_gate.hpp owns the production
/// implementation). Declared here so api_token_store.hpp can name the gate type without pulling
/// the SCIM store header into every includer.
enum class IssuanceVerdict {
    kAdmit,
    kRefused,
    kUnavailable, ///< the gate could not decide; the store never admits on this
};

using IssuanceGateFn = std::function<IssuanceVerdict(const std::string& principal_id)>;

/// Store error strings for a refused or undecidable issuance. `engine_store_error_class.hpp`
/// classifies on these exact substrings (refused -> a permission class, unavailable -> the
/// retryable class), so a change here is a change there.
inline constexpr const char* kIssuanceRefusedMsg =
    "token issuance refused; if this persists, ask your administrator to confirm your account "
    "and the calling token are active";
/// Refusal of a bearer that asked for a token that may carry administrator authority while its
/// own may not, or for one expiring later than its own (`token_admin_eligibility.hpp`). A
/// permission outcome: it shares the "token issuance refused" key, so it classifies as
/// `IssuanceRefused`.
inline constexpr const char* kIssuanceBearerIneligibleMsg =
    "token issuance refused: this API token cannot create that token; a token that can carry "
    "administrator authority needs a calling token that can carry it too and may not expire "
    "later than it. Create it from a signed-in dashboard session, or, if only the expiry is "
    "later, request an earlier one";
inline constexpr const char* kIssuanceGateUnavailableMsg =
    "token issuance check unavailable, try again";
inline constexpr const char* kIssuanceLockUnavailableMsg =
    "token issuance lock unavailable, try again";
/// The create path's fixed answer to a failed INSERT or a pool/transaction failure: the PG text
/// goes to the log only (it can echo the caller's name, principal id and secret hash).
inline constexpr const char* kIssuanceStoreFailedMsg = "token store unavailable, try again";
/// The answer to an issuance INSERT the database rejected with a PERMANENT SQLSTATE (class 22,
/// 23 or 42; `is_permanent_store_sqlstate`). Classified as a non-retryable server fault, so the
/// text must not contain "unavailable" (the retryable key).
inline constexpr const char* kIssuanceStoreRejectedMsg = "token store rejected the request";

/// The closed audit `detail` token of a rotation refused by the bearer lifetime rule. The
/// client sees the folded `no such token to rotate`; the audit row carries this instead, so
/// an auditor can count the refusals apart from every other rotate 400.
inline constexpr const char* kAuditDetailBearerLifetime = "refused=bearer_lifetime";

/// The closed audit `detail` token of a create refused with `kIssuanceBearerIneligibleMsg`, in
/// place of the `issuance_refused` every other issuance refusal audits.
inline constexpr const char* kAuditDetailBearerNotAdminEligible = "bearer_not_admin_eligible";

} // namespace yuzu::server
