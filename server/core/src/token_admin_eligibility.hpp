#pragma once

/// @file token_admin_eligibility.hpp
/// Pure decision code: may this API TOKEN carry its owner's administrator
/// authority? It judges the token's own fields only. The owner's
/// `Administrator` grant, the identity provider's administrator-group fact and
/// the liveness of the token row are database reads made by the callers, and a
/// `kEligible` answer says nothing about any of them.
///
/// No I/O, no store types, no clock: callers hand in the token's fields and the
/// configured policy.

#include <cstdint>
#include <string_view>

#include "token_lifetime_policy.hpp"

namespace yuzu::server {

/// Default of --sso-admin-token-max-lifetime-days. `Config` repeats the number
/// (a public header cannot include this one); the option test pins the two.
inline constexpr int kDefaultSsoAdminTokenMaxLifetimeDays = 90;

/// The operator's lineage-lifetime limit. A default-constructed policy is the
/// 90-day default.
struct TokenAdminPolicy {
    std::int64_t max_lineage_secs{std::int64_t{kDefaultSsoAdminTokenMaxLifetimeDays} * 86400};
    bool unlimited{false}; ///< no lifetime limit; max_lineage_secs is then unused

    /// Administrator authority is switched off (day count -1): no token is eligible.
    [[nodiscard]] constexpr bool off() const noexcept {
        return !unlimited && max_lineage_secs == 0;
    }

    /// How old the owner's administrator-group fact may be. It follows the
    /// lifetime limit; with no lifetime limit it is the default 90 days, never
    /// unbounded.
    [[nodiscard]] constexpr std::int64_t fact_freshness_secs() const noexcept {
        return unlimited ? std::int64_t{kDefaultSsoAdminTokenMaxLifetimeDays} * 86400
                         : max_lineage_secs;
    }
};

/// Policy for a configured day count. 0 means no lifetime limit. -1 switches the
/// authority off: a negative count admits nothing.
[[nodiscard]] constexpr TokenAdminPolicy make_token_admin_policy(int max_lifetime_days) noexcept {
    if (max_lifetime_days == 0)
        return {0, true};
    if (max_lifetime_days < 0)
        return {0, false};
    return {std::int64_t{max_lifetime_days} * 86400, false};
}

/// The create and rotate rules ask two questions of the configured policy. With the authority
/// off the limit at switch-on is unknown, so a target of any lifetime counts as able to carry
/// it, and the bearer is judged at the 90-day default.
[[nodiscard]] constexpr TokenAdminPolicy target_class_policy(const TokenAdminPolicy& p) noexcept {
    return p.off() ? TokenAdminPolicy{0, true} : p;
}
[[nodiscard]] constexpr TokenAdminPolicy bearer_class_policy(const TokenAdminPolicy& p) noexcept {
    return p.off() ? TokenAdminPolicy{} : p;
}

/// Why a token is or is not eligible; the first failing check, in this order.
enum class TokenAdminEligibility {
    kEligible,
    kNotHuman,
    kNotSso,
    kServiceScoped,
    kMcpTier,
    kLifetimeUnbounded,
    kLifetimeTooLong,
    kLifetimeInvalid,
};

/// `lifetime_origin` is `ApiToken::lifetime_origin()`, never `created_at`.
/// Only the exact lower-case `oidc:` prefix is single sign-on here. An untrusted
/// lineage is ineligible under every policy, including no limit.
[[nodiscard]] constexpr TokenAdminEligibility
token_admin_eligibility(std::string_view principal_kind, std::string_view principal_id,
                        std::string_view scope_service, std::string_view mcp_tier,
                        std::int64_t lifetime_origin, std::int64_t expires_at,
                        const TokenAdminPolicy& policy) noexcept {
    constexpr std::string_view kOidcPrefix = "oidc:";
    if (principal_kind != "human")
        return TokenAdminEligibility::kNotHuman;
    if (principal_id.size() <= kOidcPrefix.size() || !principal_id.starts_with(kOidcPrefix))
        return TokenAdminEligibility::kNotSso;
    if (!scope_service.empty())
        return TokenAdminEligibility::kServiceScoped;
    if (!mcp_tier.empty())
        return TokenAdminEligibility::kMcpTier;

    const auto lineage = token_lifetime::lineage_lifetime(lifetime_origin, expires_at);
    if (lineage.kind == token_lifetime::Lineage::Kind::kInvalid)
        return TokenAdminEligibility::kLifetimeInvalid;
    if (policy.unlimited)
        return TokenAdminEligibility::kEligible;
    if (lineage.kind == token_lifetime::Lineage::Kind::kUnbounded)
        return TokenAdminEligibility::kLifetimeUnbounded;
    if (!token_lifetime::lifetime_within(lineage, policy.max_lineage_secs))
        return TokenAdminEligibility::kLifetimeTooLong;
    return TokenAdminEligibility::kEligible;
}

} // namespace yuzu::server
