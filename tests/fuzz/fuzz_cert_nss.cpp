// libFuzzer harness for the NSS certificate database read of the certificate scan (ADR-3010): read_cert9
// (certificates_keystore_nss.hpp) over SQLite, which opens the input as an in-memory image: no file is named or written.
// Every byte is chosen by whoever planted the database, its schema included.
//
// What must hold (the harness aborts otherwise): every value handed back is a copy of one column within the reader's
// value limit, the certificate not empty; the count and octets stay inside the budget; the end is one of the reader's
// closed set and a read the budget ended is never `complete`; a second read under a fresh budget gives the same result;
// and under small limits the caps hold.
//
// Links SQLite. Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh (keep the two in sync); its sources
// are in the path filters of both cflite workflows and its row is in the targets table of .clusterfuzzlite/README.md.

#include "../../agents/plugins/certificates/src/certificates_keystore_nss.hpp"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <ranges>
#include <string_view>

namespace ks = yuzu::certificates_keystore;
namespace sc = yuzu::shared::cert;

namespace {

constexpr sc::BudgetLimits kSmall{.steps = 64, .objects = 2, .bytes = 1024};

void require(bool ok) {
    if (!ok)
        std::abort();
}

void check(const ks::NssRead& read, const sc::Budget& budget) {
    constexpr auto kLimit = static_cast<std::size_t>(ks::kNssValueLimit);
    std::size_t octets = 0;
    for (const ks::NssCert& c : read.certs) {
        require(!c.der.empty() && c.der.size() <= kLimit && c.nickname.size() <= kLimit && c.trust.size() <= kLimit);
        octets += c.der.size();
    }
    require(read.certs.size() <= budget.limits().objects && octets <= budget.limits().bytes);
    require(budget.ok() || read.end != ks::NssEnd::complete);
}

bool same(const ks::NssRead& a, const ks::NssRead& b) {
    return a.end == b.end && a.wal_mode == b.wal_mode &&
           std::ranges::equal(a.certs, b.certs, [](const ks::NssCert& x, const ks::NssCert& y) {
               return x.der == y.der && x.nickname == y.nickname && x.trust == y.trust;
           });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    // the reader's own time budget is set past any run, so that the two reads can be compared
    constexpr std::chrono::hours kOwn{1};
    for (const sc::BudgetLimits& limits : {sc::BudgetLimits{}, kSmall}) {
        sc::Budget budget(limits, {}, std::nullopt, {});
        const auto first = ks::read_cert9(in, budget, kOwn);
        sc::Budget fresh(limits, {}, std::nullopt, {});
        const auto second = ks::read_cert9(in, fresh, kOwn);
        require(first.has_value() == second.has_value());
        if (!first)
            continue;
        check(*first, budget);
        require(same(*first, *second));
    }
    return 0;
}
