// libFuzzer harness for the carried-certificate readers: the CMS SignedData reader and signer roles
// (agents/shared/cert_cms.hpp) and the JWK and JWKS reader with the decoder of a key's canonical form
// (agents/shared/cert_jwk.hpp). Every byte is chosen by whoever planted the file: a reader must never read out of
// range, never throw, never recurse without a bound and never size an allocation from a number the file states.
//
// It includes no libcrypto and no libxml2 header: the container build (.clusterfuzzlite/build.sh) compiles in-tree
// sources, the STL and nlohmann json only. The profile reader (certificates_profiles.hpp) parses with libxml2 and is
// covered by the cases of tests/unit/test_certificates_profiles.cpp instead.
//
// The first input byte modulo 4 picks the reader, the rest is its input: 0 cms::read_signed_data, 1 cms::signer_roles,
// 2 jwk::parse_jwk_file, 3 jwk::decode_jwk over the bytes themselves. Every span a CMS reader hands back must lie
// inside its input, and a JWKS file with a private member must yield no key and no certificate (the harness aborts
// otherwise).
//
// Seeds (tests/fuzz/corpus/fuzz_cert_carried): the SignedData seeds are one message signed for this corpus with the
// openssl CLI (genpkey -algorithm EC P-256, req -x509 with the subject /O=Example Ltd/CN=Example Seed Signer, cms
// -sign -binary -nodetach -md sha256); the signing key was made for the seed and is not in the repository. The JWK
// seeds hold constructed coordinates (base64url of the bytes 0x01 to 0x80 in order) that are no key. seed-jwk-value-count
// is the reader selector byte 2 and one object holding 65 537 values, its own object counted (kMaxValues is 65 536), a file that is refused by
// the value count alone: every value is a zero and none is a key.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources. A
// source outside agents/shared/cert_cms*, cert_jwk*, cert_rows* and row_field* also needs the path filter of both
// cflite workflows (cflite-pr.yml, cflite-batch.yml); the .clusterfuzzlite/README.md targets table carries this
// target's row.

#include "../../agents/shared/cert_cms.hpp"
#include "../../agents/shared/cert_jwk.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <string_view>

namespace cms = yuzu::shared::cert::cms;
namespace jwk = yuzu::shared::cert::jwk;

namespace {

void require(bool ok) {
    if (!ok)
        std::abort();
}

constexpr yuzu::shared::cert::BudgetLimits kSmall{.steps = 8, .objects = 2, .bytes = 1024};

void require_capped(const yuzu::shared::cert::Budget& budget) {
    require(budget.steps() <= kSmall.steps && budget.objects() <= kSmall.objects && budget.bytes() <= kSmall.bytes);
}

bool inside(std::span<const unsigned char> whole, std::span<const unsigned char> part) {
    if (part.empty())
        return true;
    return part.data() >= whole.data() && part.data() + part.size() <= whole.data() + whole.size();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;
    const std::span<const unsigned char> body(data + 1, size - 1);
    const std::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);
    switch (data[0] % 4) {
    case 0: {
        auto read_budget = yuzu::shared::cert::production_budget({});
        if (const auto sd = cms::read_signed_data(body, read_budget)) {
            require(inside(body, sd->econtent));
            for (const auto& c : sd->certificates)
                require(inside(body, c));
            for (const auto& s : sd->signer_infos)
                require(inside(body, s.issuer) && inside(body, s.serial) && inside(body, s.unsigned_attrs));
        }
        yuzu::shared::cert::Budget small(kSmall, {}, std::nullopt, {});
        (void)cms::read_signed_data(body, small);
        require_capped(small);
        break;
    }
    case 1: {
        auto budget = yuzu::shared::cert::production_budget({});
        const auto roles = cms::signer_roles(body, budget);
        require(roles.certs.size() <= yuzu::shared::cert::kMaxCertsPerSource);
        for (const auto& rc : roles.certs)
            require(inside(body, rc.der));
        yuzu::shared::cert::Budget small(kSmall, {}, std::nullopt, {});
        require(cms::signer_roles(body, small).certs.size() <= kSmall.objects);
        require_capped(small);
        break;
    }
    case 2: {
        auto jwk_budget = yuzu::shared::cert::production_budget({});
        const auto file = jwk::parse_jwk_file(text, jwk_budget);
        // a private member anywhere refuses the whole file
        require(!file.private_seen || file.keys.empty());
        for (const auto& key : file.keys)
            (void)jwk::decode_jwk(std::span<const unsigned char>(
                reinterpret_cast<const unsigned char*>(key.canonical.data()), key.canonical.size()));
        yuzu::shared::cert::Budget small(kSmall, {}, std::nullopt, {});
        require(jwk::parse_jwk_file(text, small).keys.size() <= kSmall.objects);
        require_capped(small);
        break;
    }
    default:
        (void)jwk::decode_jwk(body);
        break;
    }
    return 0;
}
