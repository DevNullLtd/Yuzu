/**
 * test_server_token_authority_options.cpp: the operator-facing contract for
 * --sso-admin-token-max-lifetime-days: flag name, default, env spelling, range
 * and the boot warning. Parsing runs in process against a real CLI::App.
 */

#include "server_token_authority_options.hpp"
#include "../test_getenv.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdlib> // setenv/unsetenv (POSIX), _putenv_s (MSVC)
#include <optional>
#include <string>
#include <vector>

using yuzu::server::Config;
using yuzu::server::register_token_authority_options;
using yuzu::server::token_authority_options_error;
using yuzu::server::token_authority_options_warning;

namespace {

constexpr const char* kEnv = "YUZU_SSO_ADMIN_TOKEN_MAX_LIFETIME_DAYS";

bool parse(const std::vector<std::string>& args, Config& cfg, std::string* error = nullptr) {
    CLI::App app{"test"};
    register_token_authority_options(app, cfg);
    std::vector<const char*> argv;
    argv.push_back("yuzu-server");
    for (const auto& a : args)
        argv.push_back(a.c_str());
    try {
        app.parse(static_cast<int>(argv.size()), const_cast<char**>(argv.data()));
        if (error)
            *error = token_authority_options_error(app);
        return true;
    } catch (const CLI::ParseError&) {
        return false;
    }
}

std::optional<std::string> get_env(const std::string& name) {
#ifdef _WIN32
    char* buf = nullptr;
    std::size_t len = 0;
    if (_dupenv_s(&buf, &len, name.c_str()) != 0 || buf == nullptr)
        return std::nullopt;
    std::string v(buf);
    std::free(buf);
    return v;
#else
    if (const char* v = yuzu::test::get_env(name.c_str()))
        return std::string(v);
    return std::nullopt;
#endif
}

void put_env(const std::string& name, const std::optional<std::string>& value) {
#ifdef _WIN32
    (void)_putenv_s(name.c_str(), value ? value->c_str() : "");
#else
    if (value)
        ::setenv(name.c_str(), value->c_str(), 1);
    else
        ::unsetenv(name.c_str());
#endif
}

// RAII environment override that restores the previous value or absence.
struct ScopedEnv {
    std::string name;
    std::optional<std::string> previous;
    ScopedEnv(const std::string& n, const std::optional<std::string>& v)
        : name(n), previous(get_env(n)) {
        put_env(name, v);
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;
    ~ScopedEnv() { put_env(name, previous); }
};

} // namespace

TEST_CASE("Token authority options: the default is 90 days", "[token][admin][options]") {
    ScopedEnv env(kEnv, std::nullopt);
    // The Config initializer, the option default and the policy constant agree.
    CHECK(Config{}.sso_admin_token_max_lifetime_days ==
          yuzu::server::kDefaultSsoAdminTokenMaxLifetimeDays);
    Config cfg;
    cfg.sso_admin_token_max_lifetime_days = 7; // the parse must overwrite it
    REQUIRE(parse({}, cfg));
    CHECK(cfg.sso_admin_token_max_lifetime_days == 90);
    CHECK(token_authority_options_warning(cfg).empty());
}

TEST_CASE("Token authority options: the flag binds and the range is enforced",
          "[token][admin][options]") {
    ScopedEnv env(kEnv, std::nullopt);
    for (const int days : {-1, 0, 1, 30, 36500}) {
        CAPTURE(days);
        Config cfg;
        REQUIRE(parse({"--sso-admin-token-max-lifetime-days=" + std::to_string(days)}, cfg));
        CHECK(cfg.sso_admin_token_max_lifetime_days == days);
    }
    for (const char* bad : {"-2", "36501", "1.5", "abc"}) {
        CAPTURE(bad);
        Config cfg;
        CHECK_FALSE(parse({std::string{"--sso-admin-token-max-lifetime-days="} + bad}, cfg));
    }
}

TEST_CASE("Token authority options: the environment spelling is bound and checked",
          "[token][admin][options]") {
    {
        ScopedEnv env(kEnv, "14");
        Config cfg;
        REQUIRE(parse({}, cfg));
        CHECK(cfg.sso_admin_token_max_lifetime_days == 14);

        // The command line wins over the environment.
        Config cfg2;
        REQUIRE(parse({"--sso-admin-token-max-lifetime-days=55"}, cfg2));
        CHECK(cfg2.sso_admin_token_max_lifetime_days == 55);
    }
    // The parser keeps the default for a value it will not take, so boot asks and refuses.
    for (const char* bad : {"36501", "-2", "7d"}) {
        CAPTURE(bad);
        ScopedEnv env(kEnv, bad);
        Config cfg;
        std::string error;
        REQUIRE(parse({}, cfg, &error));
        CHECK_FALSE(error.empty());
    }
    {
        ScopedEnv env(kEnv, "0");
        Config cfg;
        std::string error;
        REQUIRE(parse({}, cfg, &error));
        CHECK(error.empty());
    }
}

TEST_CASE("Token authority options: 0 is warned about at boot", "[token][admin][options]") {
    Config cfg;
    cfg.sso_admin_token_max_lifetime_days = 0;
    const auto warning = token_authority_options_warning(cfg);
    CHECK(warning.find("--sso-admin-token-max-lifetime-days=0") != std::string::npos);
    CHECK(warning.find("90 days") != std::string::npos);
    cfg.sso_admin_token_max_lifetime_days = 1;
    CHECK(token_authority_options_warning(cfg).empty());
    cfg.sso_admin_token_max_lifetime_days = -1;
    const auto off = token_authority_options_warning(cfg);
    CHECK(off.find("switched off") != std::string::npos);
    CHECK(off.find("No API token can create an oidc: token") != std::string::npos);
}
