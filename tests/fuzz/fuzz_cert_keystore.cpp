// libFuzzer harness for the PURE keystore layout readers of the certificates `scan` action (ADR-3010):
// agents/plugins/certificates/src/certificates_keystore_java.hpp (JKS and JCEKS) and certificates_keystore_bks.hpp
// (BKS, versions 1 and 2). Every byte of a keystore is chosen by whoever planted the file: each length, count and
// string length must be judged against the bytes that remain before it is used, so a reader must never read out of
// range, never throw and never size an allocation from a number the file states. What it hands back must stay
// inside its input (the harness aborts otherwise).
//
// Those two headers include no OpenSSL and no SQLite: the container build (.clusterfuzzlite/build.sh) compiles
// harnesses directly with no dependency manager and has none. What does need libcrypto (the PKCS#12 and BKS
// integrity checks, certificates_keystore_pkcs.hpp), SQLite (the cert9 reader) or the work budget lives where the
// unit suites reach it (tests/unit/test_certificates_keystore_*.cpp), not here.
//
// The first input byte modulo 2 picks the reader (0 JKS and JCEKS, 1 BKS), the rest is its input. The read budget's
// cap on certificates is deliberately small (64) so the over-cap path is reached by a short input.
//
// Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh - keep the two in sync when adding sources.
// A source outside agents/shared/cert_der* and cert_object* needs the path filter of both cflite workflows
// (cflite-pr.yml, cflite-batch.yml); the .clusterfuzzlite/README.md targets table carries this target's row.

#include "../../agents/plugins/certificates/src/certificates_keystore_bks.hpp"
#include "../../agents/plugins/certificates/src/certificates_keystore_java.hpp"

#include <cert_budget.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <span>
#include <vector>

namespace ks = yuzu::certificates_keystore;
namespace sc = yuzu::shared::cert;

namespace {

constexpr std::size_t kCap = 64;

void require(bool ok) {
    if (!ok)
        std::abort();
}

bool inside(std::span<const unsigned char> whole, std::span<const unsigned char> part) {
    if (part.empty())
        return true;
    const auto* lo = whole.data();
    return part.data() >= lo && part.data() + part.size() <= lo + whole.size();
}

void check_entries(std::span<const unsigned char> bytes, const std::vector<ks::StoreEntry>& entries) {
    std::size_t certs = 0;
    for (const ks::StoreEntry& e : entries)
        for (const ks::StoreCert& c : e.certs) {
            require(inside(bytes, c.der));
            require(c.offset <= bytes.size());
            ++certs;
        }
    require(certs <= kCap);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const std::span<const unsigned char> bytes(data + 1, size - 1);
    sc::Budget budget(sc::BudgetLimits{.objects = kCap}, {}, std::nullopt, {});
    if ((data[0] & 1u) == 0) {
        if (const auto j = ks::read_java_store(bytes, budget)) {
            check_entries(bytes, j->entries);
            require(inside(bytes, j->signed_part) && inside(bytes, j->digest));
            require(j->digest.empty() || j->digest.size() == ks::kJavaDigestBytes);
            require(j->digest.empty() == j->signed_part.empty() || j->end != ks::StoreEnd::complete);
        }
    } else if (const auto b = ks::read_bks_store(bytes, budget)) {
        check_entries(bytes, b->entries);
        require(inside(bytes, b->salt) && inside(bytes, b->signed_part) && inside(bytes, b->mac));
        require(b->salt.size() <= ks::kBksMaxSaltBytes);
        require(b->mac.empty() || b->mac.size() == ks::kBksMacBytes);
    }
    return 0;
}
