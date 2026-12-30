// libFuzzer harness for the profile read of the certificates actions (ADR-3010): parse_profile
// (certificates_profiles.hpp), the libxml2 read of a configuration or provisioning profile's certificate payloads, with
// the document guard that overwrites the tree's text before it frees it. Every byte is chosen by whoever planted the
// file.
//
// What must hold (the harness aborts otherwise): a payload is an owned decoded copy, not empty, not longer than the input
// and inside the object bound; the count and octets stay inside the budget; the kind is one of the two or empty; a read
// the budget ended is never `ok`; a second parse under a fresh budget gives the same result; and under small limits the
// caps hold.
//
// Links libxml2 (the parse) and, through the plugin's headers, libcrypto. Registered in tests/fuzz/meson.build AND
// .clusterfuzzlite/build.sh (keep the two in sync); its sources are in the path filters of both cflite workflows and its
// row is in the targets table of .clusterfuzzlite/README.md.

#include "../../agents/plugins/certificates/src/certificates_profiles.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string_view>

namespace profiles = yuzu::certificates_profiles;
namespace sc = yuzu::shared::cert;

namespace {

constexpr sc::BudgetLimits kSmall{.steps = 64, .objects = 2, .bytes = 1024};

void require(bool ok) {
    if (!ok)
        std::abort();
}

void check(std::string_view in, const profiles::Profile& profile, const sc::Budget& budget) {
    std::size_t octets = 0;
    for (const profiles::ProfileCert& c : profile.certs) {
        require(c.bytes.size() != 0 && c.bytes.size() <= in.size() && c.bytes.size() <= sc::kMaxObjectBytes);
        octets += c.bytes.size();
    }
    require(profile.certs.size() <= budget.limits().objects && octets <= budget.limits().bytes);
    require(profile.kind.empty() || profile.kind == "configuration" || profile.kind == "provisioning");
    require(budget.ok() || !profile.ok);
}

bool same(const profiles::Profile& a, const profiles::Profile& b) {
    return a.kind == b.kind && a.ok == b.ok && a.binary_plist == b.binary_plist && a.over_bound == b.over_bound &&
           std::ranges::equal(a.certs, b.certs, [](const profiles::ProfileCert& x, const profiles::ProfileCert& y) {
               return x.payload == y.payload && x.bytes.view() == y.bytes.view();
           });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    for (const sc::BudgetLimits& limits : {sc::BudgetLimits{}, kSmall}) {
        sc::Budget budget(limits, {}, std::nullopt, {});
        const auto first = profiles::parse_profile(in, budget);
        check(in, first, budget);
        sc::Budget fresh(limits, {}, std::nullopt, {});
        require(same(first, profiles::parse_profile(in, fresh)));
    }
    return 0;
}
