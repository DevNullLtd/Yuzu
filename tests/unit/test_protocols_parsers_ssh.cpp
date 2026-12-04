/**
 * test_protocols_parsers_ssh.cpp -- the certificates plugin's sshd_config and ssh_config parser on
 * the shared lexer: algorithm lists with their prefixes, Match and Host scopes, first value wins,
 * and the file references. Portable, no I/O. Specimens are CONSTRUCTED from sshd_config(5) and
 * ssh_config(5); none is a capture.
 */
#include <catch2/catch_test_macros.hpp>

#include "protocols_parsers_ssh.hpp"

#include <map>
#include <string>
#include <vector>

using namespace yuzu::certificates_protocols;

namespace {

struct Run {
    std::vector<Row> rows;
    ParseEnd end;
};

Run run_ssh(std::string_view text, SshDialect d, const IncludeFn& inc = nullptr) {
    Run r;
    const RowSink sink = [&r](const Row& row) {
        r.rows.push_back(row);
        return true;
    };
    Emitter out(sink, r.end);
    SshState st;
    st.dialect = d;
    const FileCtx f{d == SshDialect::server ? "linux.sshd" : "linux.ssh", d == SshDialect::server ? "sshd" : "ssh",
                    Family::ssh, d == SshDialect::server ? "/etc/ssh/sshd_config" : "/etc/ssh/ssh_config"};
    REQUIRE(parse_ssh_config(text, f, st, out, inc));
    REQUIRE(finish_ssh_config(f, st, out));
    return r;
}

const Setting& S(const Row& r) { return std::get<Setting>(r); }
const Binding& B(const Row& r) { return std::get<Binding>(r); }

} // namespace

TEST_CASE("protocols ssh: algorithm lists keep their +, - and ^ prefixes as written", "[protocols][ssh]") {
    const auto r = run_ssh(
        "Ciphers +aes128-cbc,aes256-ctr\n"
        "KexAlgorithms -diffie-hellman-group1-sha1\n"
        "MACs ^hmac-sha2-512-etm@openssh.com\n"
        "HostKeyAlgorithms ssh-ed25519\n"
        "CASignatureAlgorithms ssh-ed25519,rsa-sha2-512\n"
        "PubkeyAcceptedKeyTypes ssh-rsa\n"
        "HostbasedAcceptedAlgorithms ssh-ed25519\n"
        "X11Forwarding yes\n"
        "PasswordAuthentication yes\n",
        SshDialect::server);
    REQUIRE(r.rows.size() == 7);
    CHECK(S(r.rows[0]).key == "ciphers");
    CHECK(S(r.rows[0]).value == "+aes128-cbc,aes256-ctr");
    CHECK(S(r.rows[1]).value == "-diffie-hellman-group1-sha1");
    CHECK(S(r.rows[2]).value == "^hmac-sha2-512-etm@openssh.com");
    CHECK(S(r.rows[5]).key == "pubkeyacceptedalgorithms"); // the old alias
    CHECK(S(r.rows[0]).role == Role::server);
    CHECK(S(r.rows[0]).family == Family::ssh);
    CHECK(S(r.rows[0]).source_id == "linux.sshd");
    CHECK(S(r.rows[0]).scope == "global");
    CHECK(S(r.rows[0]).locator == "/etc/ssh/sshd_config:1");
}

TEST_CASE("protocols ssh: an unset list is one default row, never a guessed list", "[protocols][ssh]") {
    const auto r = run_ssh("Ciphers aes256-ctr\n", SshDialect::client);
    REQUIRE(r.rows.size() == 3);
    CHECK(S(r.rows[0]).role == Role::client);
    CHECK(S(r.rows[1]).key == "kexalgorithms");
    CHECK(S(r.rows[1]).origin == Origin::default_);
    CHECK(S(r.rows[1]).value == "implementation_default");
    CHECK(S(r.rows[2]).key == "macs");
}

TEST_CASE("protocols ssh: the first value wins within a scope and Match and Host blocks are their own scope",
          "[protocols][ssh]") {
    const auto r = run_ssh(
        "Ciphers aes256-ctr\n"
        "Ciphers aes128-ctr\n"
        "KexAlgorithms curve25519-sha256\n"
        "Match User legacy Address 10.0.0.*\n"
        "Ciphers +3des-cbc\n"
        "Ciphers ignored\n"
        "Match all\n"
        "Ciphers aes256-gcm@openssh.com\n"
        "MACs hmac-sha2-256\n",
        SshDialect::server);
    // global ciphers, global kex, match:User.. ciphers, match:all ciphers, match:all macs, default macs
    REQUIRE(r.rows.size() == 6);
    CHECK(S(r.rows[0]).value == "aes256-ctr");
    CHECK(S(r.rows[2]).scope == "match:User legacy Address 10.0.0.*");
    CHECK(S(r.rows[2]).value == "+3des-cbc");
    CHECK(S(r.rows[3]).scope == "match:all");
    CHECK(S(r.rows[4]).key == "macs");
    // A MACs set only inside a Match block does not stop the global default row.
    CHECK(S(r.rows[5]).key == "macs");
    CHECK(S(r.rows[5]).origin == Origin::default_);

    const auto c = run_ssh("Host *.corp\nCiphers aes256-ctr\nHost *\nCiphers aes128-ctr\n", SshDialect::client);
    CHECK(S(c.rows[0]).scope == "host:*.corp");
    CHECK(S(c.rows[1]).scope == "host:*");
}

TEST_CASE("protocols ssh: Include is followed through the leg in the scope it appears in", "[protocols][ssh]") {
    const std::map<std::string, std::string> files = {{"/etc/ssh/sshd_config.d/*.conf", "Ciphers aes256-ctr\n"}};
    std::vector<std::string> asked;
    const IncludeFn inc = [&](std::string_view p, const IncludeParse& one) {
        asked.emplace_back(p);
        const auto it = files.find(std::string(p));
        return it == files.end() ? true : one(it->second, "/etc/ssh/sshd_config.d/50-x.conf");
    };
    const auto r = run_ssh("Include /etc/ssh/sshd_config.d/*.conf /etc/ssh/missing.conf\nCiphers ignored-first-wins\n",
                           SshDialect::server, inc);
    REQUIRE(asked.size() == 2);
    CHECK(S(r.rows[0]).value == "aes256-ctr"); // the included first value wins over the later line
    CHECK(S(r.rows[0]).locator == "/etc/ssh/sshd_config.d/50-x.conf:1");
}

TEST_CASE("protocols ssh: trustedusercakeys, hostcertificate and hostkey are references, never opened",
          "[protocols][ssh]") {
    const auto r = run_ssh(
        "HostKey /etc/ssh/ssh_host_ed25519_key\n"
        "HostKey /etc/ssh/ssh_host_rsa_key\n"
        "HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\n"
        "TrustedUserCAKeys /etc/ssh/user_ca.pub\n"
        "TrustedUserCAKeys none\n"
        "AuthorizedKeysFile .ssh/authorized_keys\n",
        SshDialect::server);
    std::vector<const Binding*> bindings;
    for (const auto& row : r.rows)
        if (std::holds_alternative<Binding>(row))
            bindings.push_back(&B(row));
    REQUIRE(bindings.size() == 4);
    CHECK(bindings[0]->ref == "/etc/ssh/ssh_host_ed25519_key");
    CHECK(bindings[1]->ref == "/etc/ssh/ssh_host_rsa_key"); // repeated: every HostKey counts
    CHECK(bindings[2]->ref == "/etc/ssh/ssh_host_ed25519_key-cert.pub");
    CHECK(bindings[3]->ref == "/etc/ssh/user_ca.pub");
    for (const auto* b : bindings) {
        CHECK(b->ref_kind == RefKind::path);
        CHECK(b->resolve == Resolve::unsupported_ref);
        CHECK(b->cert_id == "-");
    }
    for (const auto& row : r.rows)
        CHECK(format_row(row).find("authorized_keys") == std::string::npos); // not allow-listed
    // The CA that verifies users is a trust anchor; the host key and host certificate are what sshd presents.
    CHECK(bindings[0]->use == Use::presented);
    CHECK(bindings[2]->use == Use::presented);
    CHECK(bindings[3]->use == Use::trust_anchor);
}

TEST_CASE("protocols ssh: an unterminated quote is a coverage reason and the line is skipped", "[protocols][ssh]") {
    const auto r = run_ssh("Ciphers \"aes256-ctr\nMACs hmac-sha2-256\n", SshDialect::server);
    CHECK(r.end.state == CoverageState::partial);
    CHECK(r.end.reason == reason::malformed_config);
    CHECK(S(r.rows[0]).key == "macs");
}

TEST_CASE("protocols ssh: a sink that returns false stops the parser", "[protocols][ssh]") {
    std::size_t seen = 0;
    ParseEnd end;
    const RowSink sink = [&](const Row&) { return ++seen < 1; };
    Emitter out(sink, end);
    SshState st;
    const FileCtx f{"linux.sshd", "sshd", Family::ssh, "/etc/ssh/sshd_config"};
    CHECK_FALSE(parse_ssh_config("Ciphers a\nMACs b\nKexAlgorithms c\n", f, st, out, nullptr));
    CHECK(seen == 1);
    CHECK(end.interrupted);
}
