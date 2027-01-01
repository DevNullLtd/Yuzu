// The checks the whole-file certificate harnesses share (fuzz_cert_openpgp, _keybox, _p11kit, _ssh): what a parse of
// one file hands back, what a decode of each of its objects reports, and that a second parse gives the same. The
// PKCS#12 harness uses the parts that fit it.
#pragma once

#include "../../agents/plugins/certificates/src/certificates_ssh_openpgp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <initializer_list>
#include <optional>
#include <ranges>
#include <string_view>

namespace fuzz_cert {

namespace cd = yuzu::certificates_discover;
namespace sc = yuzu::shared::cert;

inline constexpr sc::BudgetLimits kSmall{.steps = 64, .objects = 2, .bytes = 1024};

inline void require(bool ok) {
    if (!ok)
        std::abort();
}

inline void inside(sc::Span s, std::size_t size) {
    require(s.off <= size && s.len <= size - s.off);
}

/// The decode of one object: a range it reports is a range of the object's own bytes.
inline void decode(const cd::FileObject& o) {
    sc::Budget budget({}, {}, std::nullopt, {});
    const auto bytes = o.der.view();
    const auto rec = yuzu::certificates_ssh_openpgp::decode_object(o.kind, bytes, std::nullopt, budget);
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

/// Every offset is inside the input; an object is an owned copy, not empty, not longer than the input and inside
/// `bound`; the count and octets stay inside the budget; a gap is partial and carries a non-empty reason; and a budget
/// that refused is said by a gap with its reason, or with `also`, the one other reason this reader answers then.
inline void check(std::string_view in, const cd::ParsedFile& parsed, const sc::Budget& budget, std::size_t bound,
                  std::string_view also) {
    std::size_t octets = 0;
    for (const cd::FileObject& o : parsed.objects) {
        require(o.der.size() != 0 && o.der.size() <= in.size() && o.der.size() <= bound);
        require(!o.offset || *o.offset <= in.size());
        octets += o.der.size();
    }
    require(parsed.objects.size() <= budget.limits().objects && octets <= budget.limits().bytes);
    bool said = false;
    for (const auto& g : parsed.gaps) {
        require(g.state == sc::CoverageState::partial && !g.reason.empty());
        said = said || g.reason.view() == sc::budget_reason(budget.stopped()) || g.reason.view() == also;
    }
    require(budget.ok() || said);
}

inline bool same_prop(const sc::Prop& a, const sc::Prop& b) {
    return a.key == b.key && a.value == b.value && a.len == b.len && a.over_bound == b.over_bound;
}

inline bool same(const cd::ParsedFile& a, const cd::ParsedFile& b) {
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

/// One input under the production limits and under small ones: parsed, checked, every object decoded, and parsed again
/// under a fresh budget to the same result. `parse(in, budget)` is the reader under test.
template <typename Parse>
void drive(std::string_view in, const Parse& parse, std::size_t bound, std::string_view also = {}) {
    for (const sc::BudgetLimits& limits : {sc::BudgetLimits{}, kSmall}) {
        sc::Budget budget(limits, {}, std::nullopt, {});
        const cd::ParsedFile first = parse(in, budget);
        check(in, first, budget, bound, also);
        for (const cd::FileObject& o : first.objects)
            decode(o);
        sc::Budget fresh(limits, {}, std::nullopt, {});
        require(same(first, parse(in, fresh)));
    }
}

} // namespace fuzz_cert
