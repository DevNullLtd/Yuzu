// libFuzzer harness for the whole GnuPG keybox read of the certificates actions (ADR-3010): parse_key_file with
// KeyFormat::keybox (certificates_ssh_openpgp.hpp over cert_keybox.hpp: the blob framing, the secret check, the split of
// each keyblock) and the decode of every object it hands back. Every byte is chosen by whoever planted the file.
//
// What must hold (the harness aborts otherwise): every offset is inside the input; an object is an owned copy, not
// empty, not longer than the input and inside the blob bound; the count and octets stay inside the budget; every range a
// decode reports lies inside that object's own bytes; a gap is partial with a reason of the closed table; a second parse
// under a fresh budget gives the same result; and under small limits the caps hold and a refusing budget is said.
//
// Links libcrypto (the SHA-1 of a fingerprint). Registered in tests/fuzz/meson.build AND .clusterfuzzlite/build.sh
// (keep the two in sync); its sources are in the path filters of both cflite workflows and its row is in the targets
// table of .clusterfuzzlite/README.md.

#include "../../agents/plugins/certificates/src/certificates_ssh_openpgp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <ranges>
#include <string_view>

namespace so = yuzu::certificates_ssh_openpgp;
namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;

namespace {

constexpr sc::BudgetLimits kSmall{.steps = 64, .objects = 2, .bytes = 1024};

void require(bool ok) {
    if (!ok)
        std::abort();
}

void inside(sc::Span s, std::size_t size) {
    require(s.off <= size && s.len <= size - s.off);
}

cd::ParsedFile parse(std::string_view in, sc::Budget& budget) {
    return so::parse_key_file("fuzz.kbx", in, so::KeyFormat::keybox, true, budget);
}

void check(std::string_view in, const cd::ParsedFile& parsed, const sc::Budget& budget) {
    std::size_t octets = 0;
    for (const cd::FileObject& o : parsed.objects) {
        require(o.der.size() != 0 && o.der.size() <= in.size() && o.der.size() <= sc::kMaxKeyboxBlob);
        require(!o.offset || *o.offset <= in.size());
        octets += o.der.size();
    }
    require(parsed.objects.size() <= budget.limits().objects && octets <= budget.limits().bytes);
    bool said = false;
    for (const auto& g : parsed.gaps) {
        require(g.state == sc::CoverageState::partial && !g.reason.empty());
        said = said || g.reason.view() == sc::budget_reason(budget.stopped()) || g.reason.view() == "format_unsupported";
    }
    require(budget.ok() || said);
}

/// The decode of every object: a range it reports is a range of the object's own bytes.
void decode(const cd::ParsedFile& parsed) {
    for (const cd::FileObject& o : parsed.objects) {
        sc::Budget budget({}, {}, std::nullopt, {});
        const auto bytes = o.der.view();
        const auto rec = so::decode_object(o.kind, bytes, std::nullopt, budget);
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
}

bool same_prop(const sc::Prop& a, const sc::Prop& b) {
    return a.key == b.key && a.value == b.value && a.len == b.len && a.over_bound == b.over_bound;
}

bool same(const cd::ParsedFile& a, const cd::ParsedFile& b) {
    if (a.objects.size() != b.objects.size() || a.gaps.size() != b.gaps.size())
        return false;
    for (std::size_t i = 0; i < a.objects.size(); ++i) {
        const auto x = a.objects[i].der.view();
        const auto y = b.objects[i].der.view();
        if (a.objects[i].kind != b.objects[i].kind || a.objects[i].offset != b.objects[i].offset ||
            a.objects[i].index != b.objects[i].index || !std::equal(x.begin(), x.end(), y.begin(), y.end()) ||
            !std::ranges::equal(a.objects[i].props, b.objects[i].props, same_prop))
            return false;
    }
    for (std::size_t i = 0; i < a.gaps.size(); ++i)
        if (a.gaps[i].state != b.gaps[i].state || a.gaps[i].reason != b.gaps[i].reason)
            return false;
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view in(reinterpret_cast<const char*>(data), size);
    for (const sc::BudgetLimits& limits : {sc::BudgetLimits{}, kSmall}) {
        sc::Budget budget(limits, {}, std::nullopt, {});
        const auto first = parse(in, budget);
        check(in, first, budget);
        decode(first);
        sc::Budget fresh(limits, {}, std::nullopt, {});
        require(same(first, parse(in, fresh)));
    }
    return 0;
}
