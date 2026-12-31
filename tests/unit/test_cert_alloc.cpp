/**
 * test_cert_alloc.cpp -- what a certificate walk keeps and reports when an allocation fails, what the certificates
 * plugin's configuration readers leave in freed memory, and what its chunk reader keeps when a prepare throws.
 *
 * Separate executable: the failing and watching operator new replaces the global one, which is process-wide
 * (as in test_smbios_alloc_budget.cpp). Built on Linux and macOS; not under sanitizers and not
 * on Windows.
 */
#include <cert_cms.hpp>
#include <cert_jwk.hpp>

#include "certificates_file_leg.hpp"
#include "protocols_parsers_ipsec.hpp"
#include "protocols_parsers_servers.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <new>
#include <string>
#include <string_view>
#include <vector>

#include "cert_cms_signers_fixtures.hpp"

namespace sc = yuzu::shared::cert;
namespace cms = yuzu::shared::cert::cms;
namespace jwk = yuzu::shared::cert::jwk;

namespace {
// 0 is disarmed; n fails the nth allocation from the arming, once. thread_local: Catch2's own threads are untouched.
thread_local std::size_t g_fail_in = 0;
// while set, every block freed on this thread is searched for the needle first
thread_local std::string_view g_needle{};
thread_local std::size_t g_needle_freed = 0;
// while set, the bytes held by the blocks allocated and freed on this thread are followed, and their highest total kept
thread_local bool g_measure = false;
thread_local std::ptrdiff_t g_held = 0;
thread_local std::ptrdiff_t g_peak = 0;
// while non-zero, the allocations of at least that many bytes on this thread are counted
thread_local std::size_t g_count_from = 0;
thread_local std::size_t g_counted = 0;

/// The header that keeps a block's size, wide enough to keep the block aligned as operator new promises.
constexpr std::size_t kHeader = alignof(std::max_align_t);

void release(void* p) noexcept {
    if (p == nullptr)
        return;
    auto* base = static_cast<unsigned char*>(p) - kHeader;
    std::size_t n = 0;
    std::memcpy(&n, base, sizeof n);
    if (g_measure)
        g_held -= static_cast<std::ptrdiff_t>(n);
    if (!g_needle.empty() && std::string_view(static_cast<const char*>(p), n).find(g_needle) != std::string_view::npos)
        ++g_needle_freed;
    std::free(base);
}
} // namespace

void* operator new(std::size_t n) {
    if (g_fail_in != 0 && --g_fail_in == 0)
        throw std::bad_alloc{};
    if (g_count_from != 0 && n >= g_count_from)
        ++g_counted;
    if (auto* base = static_cast<unsigned char*>(std::malloc(kHeader + n))) {
        std::memcpy(base, &n, sizeof n);
        if (g_measure) {
            g_held += static_cast<std::ptrdiff_t>(n);
            if (g_held > g_peak)
                g_peak = g_held;
        }
        return base + kHeader;
    }
    throw std::bad_alloc{};
}
void operator delete(void* p) noexcept { release(p); }
void operator delete(void* p, std::size_t) noexcept { release(p); }

#if !defined(_WIN32)
// This binary does not link agent core: the two calls of the POSIX chunk reader are doubles here.
namespace {
std::vector<std::vector<std::string>> g_prepared_lists; // the list each prepare was given
bool g_prepare_throws = false;
} // namespace

namespace yuzu::agent {
std::shared_ptr<const RefusedMounts> prepare_refused_mounts(std::vector<std::string> mounts) {
    g_prepared_lists.push_back(mounts);
    if (g_prepare_throws)
        throw std::bad_alloc{}; // after the argument was taken: the latest point a prepare can fail
    return nullptr;
}
FileContentRead read_file_content_chunk(std::shared_ptr<const RefusedMounts>, const std::string&, std::uint64_t,
                                        std::size_t, std::chrono::milliseconds) {
    return {};
}
} // namespace yuzu::agent

TEST_CASE("cert alloc: a refused-mount list whose prepare threw is handed whole to the next read", "[cert_alloc]") {
    const std::vector<std::string> mounts{"/mnt/network-share-one", "/mnt/network-share-two"};
    const auto read = yuzu::certificates_discover::bounded_chunk_reader(mounts);
    g_prepare_throws = true;
    CHECK_THROWS_AS(read("/etc/ssl/a.pem", 0, 16), std::bad_alloc);
    g_prepare_throws = false;
    (void)read("/etc/ssl/a.pem", 0, 16);
    REQUIRE(g_prepared_lists.size() == 2);
    CHECK(g_prepared_lists[0] == mounts);
    CHECK(g_prepared_lists[1] == mounts);
}
#endif

TEST_CASE("cert alloc: signer_roles keeps the certificates it listed before an allocation failure", "[cert_alloc]") {
    const cmsfx::CertSpec signer{"ca", "signer", {0x01}};
    cmsfx::SdSpec spec;
    spec.certs = {cmsfx::certificate(signer), cmsfx::certificate({"ca", "second", {0x02}}),
                  cmsfx::certificate({"ca", "third", {0x03}})};
    spec.signers = {cmsfx::signer_info_for(signer)};
    const cmsfx::Der der = cmsfx::signed_data(spec);

    sc::Budget whole_budget = sc::production_budget({});
    const cms::Roles whole = cms::signer_roles(der, whole_budget);
    REQUIRE(whole.stop == cms::Stop::none);
    REQUIRE(whole.certs.size() == 3);

    bool kept_some = false;
    bool finished = false;
    for (std::size_t n = 1; n < 1000 && !finished; ++n) {
        sc::Budget budget = sc::production_budget({});
        g_fail_in = n;
        const cms::Roles got = cms::signer_roles(der, budget);
        finished = g_fail_in != 0; // the walk made fewer than n allocations
        g_fail_in = 0;
        if (finished)
            break;
        INFO("allocation " << n);
        CHECK(got.stop == cms::Stop::failed);
        CHECK(budget.stopped() == sc::BudgetStop::memory);
        REQUIRE(got.certs.size() <= whole.certs.size());
        for (std::size_t i = 0; i < got.certs.size(); ++i) {
            CHECK(got.certs[i].der.data() == whole.certs[i].der.data());
            CHECK(got.certs[i].role == whole.certs[i].role);
        }
        kept_some = kept_some || (!got.certs.empty() && got.certs.size() < whole.certs.size());
    }
    CHECK(finished);
    CHECK(kept_some);
}

TEST_CASE("cert alloc: a JWK file whose parse cannot allocate is stopped for memory", "[cert_alloc]") {
    const std::string text = R"({"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]})";
    // only the first allocation: nlohmann's destructor allocates, so a later one could fail inside a destructor
    sc::Budget budget = sc::production_budget({});
    g_fail_in = 1;
    const jwk::JwkFile got = jwk::parse_jwk_file(text, budget);
    g_fail_in = 0;
    CHECK(got.stopped);
    CHECK_FALSE(got.ok);
    CHECK(budget.stopped() == sc::BudgetStop::memory);
}

TEST_CASE("cert alloc: a swanctl reference that names a PIN is copied into no block that is freed", "[cert_alloc]") {
    namespace cp = yuzu::certificates_protocols;
    const std::string needle = "S3CRET-pin";
    g_needle = needle;
    g_needle_freed = 0;
    { const std::string control = "a block that does hold " + needle; } // the watch sees what it looks for
    CHECK(g_needle_freed == 1);
    g_needle = {};

    const std::string text = "connections {\n corp {\n  local {\n   certs = pkcs11:token=corp;object=host;pin-value=" + needle +
                             "\n  }\n }\n}\n";
    cp::ParseEnd end;
    std::string bound;
    const cp::RowSink sink = [&bound](const cp::Row& row) {
        if (const auto* b = std::get_if<cp::Binding>(&row))
            bound += b->ref;
        return true;
    };
    cp::Emitter out(sink, end);
    cp::SwanctlState state{"/etc/swanctl", {}, {}};
    const cp::FileCtx file{"linux.swanctl", "strongswan", cp::Family::ipsec, "/etc/swanctl/swanctl.conf"};
    g_needle = needle;
    g_needle_freed = 0;
    CHECK(cp::parse_swanctl_conf(text, file, state, out, {}));
    g_needle = {};
    CHECK(g_needle_freed == 0);
    CHECK(bound == "pkcs11:");
}

TEST_CASE("cert alloc: a long Apache argument and a long quoted nginx word are each allocated once", "[cert_alloc]") {
    namespace cp = yuzu::certificates_protocols;
    const std::string word(1000, 'a');
    const std::string quoted = "\"" + word + "\\\"\""; // quoted, with one escaped quote
    const std::string line = quoted + " " + word;
    g_count_from = 200; // above every block the argument list itself takes
    g_counted = 0;
    const auto args = cp::detail::apache_args(line);
    g_count_from = 0;
    CHECK(g_counted == 2);
    REQUIRE(args);
    CHECK(*args == std::vector<std::string>{word + "\"", word});

    const std::string statement = quoted + ";";
    cp::detail::NginxLexer lex(statement);
    g_count_from = 200;
    g_counted = 0;
    const auto tok = lex.next();
    g_count_from = 0;
    CHECK(g_counted == 1);
    CHECK(tok.text == word + "\"");
}

TEST_CASE("cert alloc: the words of an nginx statement at the word bound are moved, never copied", "[cert_alloc]") {
    namespace cp = yuzu::certificates_protocols;
    // one directive of kMaxStatementWords words: the name and 1,023 arguments of 1,000 octets
    std::string text = "ssl_ciphers";
    for (std::size_t i = 1; i < cp::kMaxStatementWords; ++i)
        text += " " + std::string(1000, 'a');
    text += ";\n";
    cp::ParseEnd end;
    const cp::RowSink sink = [](const cp::Row&) { return true; };
    cp::Emitter out(sink, end);
    cp::NginxState state;
    const cp::FileCtx file{"linux.nginx", "nginx", cp::Family::tls, "/etc/nginx/nginx.conf"};
    g_held = g_peak = 0;
    g_measure = true;
    CHECK(cp::parse_nginx_conf(text, file, state, out, {}));
    g_measure = false;
    // the words once and their joined value once; a second copy of either takes the peak past the pin
    CHECK(g_peak > static_cast<std::ptrdiff_t>(text.size()));
    CHECK(g_peak < static_cast<std::ptrdiff_t>(text.size() * 9 / 4));
}

TEST_CASE("cert alloc: a NetworkManager psk is left in no block that is freed", "[cert_alloc]") {
    namespace cp = yuzu::certificates_protocols;
    const std::string needle = "seeded-wifi-passphrase-of-more-than-a-small-string";
    const std::string text = "[wifi-security]\nkey-mgmt=wpa-psk\npsk=" + needle + "\n";
    cp::ParseEnd end;
    std::size_t rows = 0;
    const cp::RowSink sink = [&rows](const cp::Row&) {
        ++rows;
        return true;
    };
    cp::Emitter out(sink, end);
    const cp::FileCtx file{"linux.networkmanager", "networkmanager", cp::Family::tls, "system-connections/1"};
    g_needle = needle;
    g_needle_freed = 0;
    CHECK(cp::parse_nm_keyfile(text, file, out));
    g_needle = {};
    CHECK(g_needle_freed == 0);
    CHECK(rows == 1); // key-mgmt, so the file was read
}
