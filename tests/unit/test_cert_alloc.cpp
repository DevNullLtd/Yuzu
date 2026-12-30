/**
 * test_cert_alloc.cpp -- what a certificate walk keeps and reports when an allocation fails.
 *
 * Separate executable: the failing operator new replaces the global one, which is process-wide
 * (as in test_smbios_alloc_budget.cpp). Built on Linux and macOS; not under sanitizers and not
 * on Windows.
 */
#include <cert_cms.hpp>
#include <cert_jwk.hpp>

#include <catch2/catch_test_macros.hpp>

#include <cstddef>
#include <cstdlib>
#include <new>
#include <string>

#include "cert_cms_signers_fixtures.hpp"

namespace sc = yuzu::shared::cert;
namespace cms = yuzu::shared::cert::cms;
namespace jwk = yuzu::shared::cert::jwk;

namespace {
// 0 is disarmed; n fails the nth allocation from the arming, once. thread_local: Catch2's own threads are untouched.
thread_local std::size_t g_fail_in = 0;
} // namespace

void* operator new(std::size_t n) {
    if (g_fail_in != 0 && --g_fail_in == 0)
        throw std::bad_alloc{};
    if (void* p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc{};
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }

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
