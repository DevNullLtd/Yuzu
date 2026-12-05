/**
 * test_sshd_config_lex.cpp -- the hoisted sshd_config lexer and Include expansion
 * (agents/shared/sshd_config_lex.hpp): the names remote_access_audit keeps by using-declaration,
 * and the explicit include context the certificates plugin uses on Linux, macOS and Windows.
 * Portable, no I/O. Every specimen is CONSTRUCTED from sshd_config(5) and OpenSSH misc.c.
 */
#include <catch2/catch_test_macros.hpp>

#include "remote_access_audit_config_parsers.hpp"
#include "sshd_config_lex.hpp"

#include <string>
#include <type_traits>

namespace lex = yuzu::shared::sshd_lex;
using K = lex::IncludeSpec::Kind;

namespace {
const lex::IncludeContext kLinux{"/etc/ssh/", false};
const lex::IncludeContext kMac{"/private/etc/ssh/", false};
const lex::IncludeContext kWin{"C:\\ProgramData\\ssh", true};
} // namespace

TEST_CASE("sshd lex: remote_access_audit keeps the hoisted names", "[sshd_lex]") {
    static_assert(std::is_same_v<yuzu::remote_access_audit::SshdLine, lex::SshdLine>);
    static_assert(std::is_same_v<yuzu::remote_access_audit::IncludeSpec, lex::IncludeSpec>);
    bool bad = false;
    const auto line = yuzu::remote_access_audit::split_sshd_line("  Ciphers  aes256-ctr,aes128-ctr # c", bad);
    REQUIRE(line);
    CHECK(line->keyword == "ciphers");
    REQUIRE(line->args.size() == 1);
    CHECK(line->args[0] == "aes256-ctr,aes128-ctr");
    CHECK_FALSE(bad);
}

TEST_CASE("sshd lex: quoting, comments and the equals form", "[sshd_lex]") {
    bool bad = false;
    auto l = lex::split_sshd_line("Include \"/etc/ssh/a b.conf\" other", bad);
    REQUIRE(l);
    REQUIRE(l->args.size() == 2);
    CHECK(l->args[0] == "/etc/ssh/a b.conf");
    CHECK(l->args[1] == "other");

    l = lex::split_sshd_line("MACs=hmac-sha2-256", bad);
    REQUIRE(l);
    CHECK(l->keyword == "macs");
    CHECK(l->args == std::vector<std::string>{"hmac-sha2-256"});

    // A '#' that starts a token ends the line; inside a token it is literal.
    l = lex::split_sshd_line("HostKey /etc/ssh/k#1 #tail", bad);
    REQUIRE(l);
    CHECK(l->args == std::vector<std::string>{"/etc/ssh/k#1"});

    CHECK_FALSE(lex::split_sshd_line("# comment", bad));
    CHECK_FALSE(bad);
    CHECK_FALSE(lex::split_sshd_line("Ciphers \"aes256-ctr", bad));
    CHECK(bad);
    CHECK_FALSE(lex::argv_split("a \"b", true).has_value());
}

TEST_CASE("sshd lex: one-argument wrapper equals the Linux context", "[sshd_lex]") {
    for (const char* arg : {"a.conf", "/a.conf", "conf.d/*", "/etc/ssh/sshd_config.d/*.conf", "~/x.conf",
                            "/etc/*/x.conf", "/etc/ssh/a\\*.conf", ""}) {
        const auto one = yuzu::remote_access_audit::expand_include_pattern(arg);
        const auto two = lex::expand_include_pattern(arg, kLinux);
        CHECK(one.kind == two.kind);
        CHECK(one.path == two.path);
        CHECK(one.dir == two.dir);
        CHECK(one.leaf == two.leaf);
    }
    CHECK(yuzu::remote_access_audit::expand_include_pattern("a.conf").path == "/etc/ssh/a.conf");
}

TEST_CASE("sshd lex: a relative argument resolves against the context base", "[sshd_lex]") {
    CHECK(lex::expand_include_pattern("a.conf", kLinux).path == "/etc/ssh/a.conf");
    CHECK(lex::expand_include_pattern("a.conf", kMac).path == "/private/etc/ssh/a.conf");
    CHECK(lex::expand_include_pattern("a.conf", lex::IncludeContext{"/x", false}).path == "/x/a.conf");
    const auto g = lex::expand_include_pattern("sshd_config.d/*.conf", kMac);
    CHECK(g.kind == K::glob);
    CHECK(g.dir == "/private/etc/ssh/sshd_config.d");
    CHECK(g.leaf == "*.conf");
    // An absolute POSIX path is taken as written in every context (the macOS alias is applied later).
    CHECK(lex::expand_include_pattern("/etc/ssh/crypto.conf", kMac).path == "/etc/ssh/crypto.conf");
    CHECK(lex::expand_include_pattern("/etc/ssh/crypto.conf", kWin).kind == K::single);
}

TEST_CASE("sshd lex: Windows paths", "[sshd_lex]") {
    const auto rel = lex::expand_include_pattern("conf.d\\a.conf", kWin);
    CHECK(rel.kind == K::single);
    CHECK(rel.path == "C:/ProgramData/ssh/conf.d/a.conf");
    CHECK(rel.dir == "C:/ProgramData/ssh/conf.d");
    CHECK(rel.leaf == "a.conf");

    const auto abs = lex::expand_include_pattern("D:\\ssh\\x.conf", kWin);
    CHECK(abs.kind == K::single);
    CHECK(abs.path == "D:/ssh/x.conf");

    const auto g = lex::expand_include_pattern("C:\\ProgramData\\ssh\\conf.d\\*.conf", kWin);
    CHECK(g.kind == K::glob);
    CHECK(g.dir == "C:/ProgramData/ssh/conf.d");
    CHECK(g.leaf == "*.conf");

    const auto root = lex::expand_include_pattern("C:\\x.conf", kWin);
    CHECK(root.kind == K::single);
    CHECK(root.dir == "C:/");

    CHECK(lex::expand_include_pattern("C:x.conf", kWin).kind == K::unsupported); // drive-relative
    CHECK(lex::expand_include_pattern("C:\\*\\x.conf", kWin).kind == K::unsupported);
    CHECK(lex::expand_include_pattern("~\\x.conf", kWin).kind == K::unsupported);
}

TEST_CASE("sshd lex: a backslash is still refused in the POSIX context", "[sshd_lex]") {
    CHECK(lex::expand_include_pattern("conf.d\\a.conf", kLinux).kind == K::unsupported);
    CHECK(lex::expand_include_pattern("a\\*.conf", kMac).kind == K::unsupported);
    // A drive letter is just a relative name there.
    CHECK(lex::expand_include_pattern("C:/x.conf", kLinux).path == "/etc/ssh/C:/x.conf");
    // The drive-root rule is a Windows rule: on POSIX `/:/x` is a directory named `:` under `/`, so its
    // dir is `/:` (no trailing slash), as before the lexer was shared.
    for (const auto& ctx : {kLinux, kMac}) {
        const auto colon = lex::expand_include_pattern("/:/x.conf", ctx);
        CHECK(colon.kind == K::single);
        CHECK(colon.dir == "/:");
        CHECK(colon.leaf == "x.conf");
        CHECK(colon.path == "/:/x.conf");
    }
}
