// libFuzzer harness for the PKCS#12 and PKCS#7 reads of the certificate scan (ADR-3010):
// certificates_keystore_pkcs.hpp (parse_pkcs12, parse_pkcs7_der, parse_pkcs7_pem) over OpenSSL, and the decode of every
// certificate they hand back. Every byte is chosen by whoever planted the file.
//
// The first input byte modulo 3 picks the reader (0 PKCS#12, 1 DER PKCS#7, 2 PEM PKCS#7), the rest is its input. The
// PKCS#12 reader is given one fixed operator password and a small key-derivation budget, so an input cannot spend the
// run on one derivation.
//
// What must hold (the harness aborts otherwise): a certificate is an owned copy, not empty and not longer than the file;
// one from a PKCS#12 safe carries no offset, one from a PKCS#7 the container's offset, inside the input; the count and
// octets stay inside the budget; every range a decode reports lies inside that certificate's own bytes; a gap is partial
// with a reason of the closed table, and a refusing budget is said; a reader that refuses the input derived nothing; a
// second parse under a fresh budget gives the same result; and under small limits the caps hold.
//
// Links libcrypto. Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh (keep the two in sync); its sources
// are in the path filters of both cflite workflows and its row is in the targets table of .clusterfuzzlite/README.md.

#include "../../agents/plugins/certificates/src/certificates_keystore_pkcs.hpp"
#include "../../agents/plugins/certificates/src/certificates_ssh_openpgp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <ranges>
#include <string_view>

namespace ks = yuzu::certificates_keystore;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;

namespace {

constexpr sc::BudgetLimits kNormal{.kdf_call = 4096, .kdf_total = 16384, .kdf_safes = 2};
constexpr sc::BudgetLimits kSmall{
    .steps = 64, .objects = 2, .bytes = 1024, .kdf_call = 2048, .kdf_total = 4096, .kdf_safes = 1};

void require(bool ok) {
    if (!ok)
        std::abort();
}

void inside(sc::Span s, std::size_t size) {
    require(s.off <= size && s.len <= size - s.off);
}

std::optional<cd::ParsedFile> parse(unsigned reader, std::string_view in, sc::Budget& budget) {
    if (reader == 0) {
        yuzu::shared::SecretBytes scratch;
        return ks::parse_pkcs12(in, budget, scratch, "changeit");
    }
    if (reader == 1)
        return ks::parse_pkcs7_der(in, 0, budget);
    return ks::parse_pkcs7_pem(in, budget);
}

void check(unsigned reader, std::string_view in, const cd::ParsedFile& parsed, const sc::Budget& budget) {
    std::size_t octets = 0;
    for (const cd::FileObject& o : parsed.objects) {
        require(o.der.size() != 0 && o.der.size() <= in.size());
        require(reader == 0 ? !o.offset : o.offset && *o.offset <= in.size());
        octets += o.der.size();

        sc::Budget decode_budget({}, {}, std::nullopt, {});
        const auto bytes = o.der.view();
        const auto rec = yuzu::certificates_ssh_openpgp::decode_object(o.kind, bytes, std::nullopt, decode_budget);
        for (const auto& f : rec.fields)
            if (f.span)
                inside(*f.span, bytes.size());
        for (const auto& e : rec.exts)
            inside(e.value, bytes.size());
        for (const auto& n : rec.names)
            inside(n.span, bytes.size());
        for (const auto& s : rec.sans)
            inside(s.span, bytes.size());
    }
    require(parsed.objects.size() <= budget.limits().objects && octets <= budget.limits().bytes);
    bool said = false;
    for (const auto& g : parsed.gaps) {
        require(g.state == sc::CoverageState::partial && !g.reason.empty());
        said = said || g.reason.view() == sc::budget_reason(budget.stopped());
    }
    require(budget.ok() || said);
}

bool same(const cd::ParsedFile& a, const cd::ParsedFile& b) {
    return std::ranges::equal(a.objects, b.objects,
                              [](const cd::FileObject& x, const cd::FileObject& y) {
                                  return x.offset == y.offset && x.index == y.index && x.alias == y.alias &&
                                         x.key_association == y.key_association &&
                                         std::ranges::equal(x.der.view(), y.der.view());
                              }) &&
           std::ranges::equal(a.gaps, b.gaps, [](const cd::SourceStatus& x, const cd::SourceStatus& y) {
               return x.state == y.state && x.reason == y.reason;
           });
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0)
        return 0;
    const unsigned reader = data[0] % 3;
    const std::string_view in(reinterpret_cast<const char*>(data + 1), size - 1);
    for (const sc::BudgetLimits& limits : {kNormal, kSmall}) {
        sc::Budget budget(limits, {}, std::nullopt, {});
        const auto first = parse(reader, in, budget);
        sc::Budget fresh(limits, {}, std::nullopt, {});
        const auto second = parse(reader, in, fresh);
        require(first.has_value() == second.has_value());
        if (!first) {
            require(budget.derivations() == 0);
            continue;
        }
        check(reader, in, *first, budget);
        require(same(*first, *second));
    }
    return 0;
}
