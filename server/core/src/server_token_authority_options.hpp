#pragma once

/// @file server_token_authority_options.hpp
/// CLI/env registration for the SSO administrator token lifetime limit, split
/// out of `main.cpp` so `test_server_token_authority_options.cpp` pins the flag
/// name, env spelling, default and range (same shape as
/// `server_ota_options.hpp`). The value is read once at boot.

#include <CLI/CLI.hpp>

#include <string>

#include <yuzu/server/server.hpp>

#include "token_admin_eligibility.hpp" // kDefaultSsoAdminTokenMaxLifetimeDays

namespace yuzu::server {

/// Largest accepted value (100 years), so the day count converted to seconds
/// stays far inside int64.
inline constexpr int kMaxSsoAdminTokenMaxLifetimeDays = 36500;

/// The value that switches SSO administrator token authority off.
inline constexpr int kSsoAdminTokenAuthorityOff = -1;

inline void register_token_authority_options(CLI::App& app, Config& cfg) {
    app.add_option("--sso-admin-token-max-lifetime-days", cfg.sso_admin_token_max_lifetime_days,
                   "Longest lifetime, in days, of an API token that can carry its single sign-on "
                   "owner's administrator authority (default: 90, range -1 to 36500). The same "
                   "number of days bounds how old the owner's last administrator sign-in may be. "
                   "0 removes the token lifetime limit; the sign-in age limit is then 90 days. "
                   "-1 switches the authority off: no API token acts as administrator through it, and "
                   "no API token can create an oidc: token with no scope or MCP tier.")
        ->default_val(kDefaultSsoAdminTokenMaxLifetimeDays)
        ->check(CLI::Range(kSsoAdminTokenAuthorityOff, kMaxSsoAdminTokenMaxLifetimeDays))
        ->envname("YUZU_SSO_ADMIN_TOKEN_MAX_LIFETIME_DAYS");
}

/// Refusal text when the environment variable is set to a value the parser did not take, or
/// empty. CLI11 drops an environment value that fails the range check and keeps the default,
/// which would turn a typo such as `7d` into 90 days. Call once after parsing.
[[nodiscard]] inline std::string token_authority_options_error(const CLI::App& app) {
    const std::string value =
        CLI::detail::get_environment_value("YUZU_SSO_ADMIN_TOKEN_MAX_LIFETIME_DAYS");
    if (value.empty() ||
        app.get_option("--sso-admin-token-max-lifetime-days")->count() != 0)
        return {};
    return "YUZU_SSO_ADMIN_TOKEN_MAX_LIFETIME_DAYS must be a whole number of days from -1 to " +
           std::to_string(kMaxSsoAdminTokenMaxLifetimeDays);
}

/// Boot warning text for a posture the operator should see, or empty.
[[nodiscard]] inline std::string token_authority_options_warning(const Config& cfg) {
    if (cfg.sso_admin_token_max_lifetime_days == kSsoAdminTokenAuthorityOff)
        return "--sso-admin-token-max-lifetime-days=-1: single sign-on administrator authority on "
               "API tokens is switched off. No API token can create an oidc: token with no scope or "
               "MCP tier; create it from a signed-in session.";
    if (cfg.sso_admin_token_max_lifetime_days != 0)
        return {};
    return "--sso-admin-token-max-lifetime-days=0: no lifetime limit applies to API tokens that "
           "carry a single sign-on administrator's authority, including tokens that never "
           "expire. The owner's last administrator sign-in must still be within " +
           std::to_string(kDefaultSsoAdminTokenMaxLifetimeDays) + " days.";
}

} // namespace yuzu::server
