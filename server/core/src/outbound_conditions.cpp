/// @file outbound_conditions.cpp
/// The response condition evaluator. See outbound_conditions.hpp for what each answer means.

#include "outbound_conditions.hpp"

#include <algorithm>
#include <compare>
#include <string>
#include <utility>
#include <variant>

#include "outbound_strict_json.hpp" // pointer_get: the one pointer lookup

namespace yuzu::server::outbound {

namespace {

using Json = nlohmann::json;

Truth truth(bool b) noexcept {
    return b ? Truth::True : Truth::False;
}

/// The value at `p`, or why there is none: False when it is absent, Doubt when the path steps into
/// a value that cannot hold it. `value` is set exactly when `why` is True.
struct Lookup {
    Truth why = Truth::False;
    const Json* value = nullptr;
};

Lookup look_up(const Json& doc, const PackPointer& p) {
    if (const Json* v = pointer_get(doc, p.ptr))
        return {Truth::True, v};
    // The nearest value on the path that does exist says why the rest does not.
    Json::json_pointer at = p.ptr;
    std::string step;
    const Json* parent = nullptr;
    while (parent == nullptr && !at.empty()) {
        step = at.back();
        at.pop_back();
        parent = pointer_get(doc, at);
    }
    if (parent == nullptr || parent->is_object() || parent->is_null())
        return {};
    // An index is "0" or digits with no leading zero (RFC 6901); any other step is a name.
    const bool index =
        step == "0" || (!step.empty() && step.front() != '0' &&
                        std::ranges::all_of(step, [](char c) { return c >= '0' && c <= '9'; }));
    return {parent->is_array() && index ? Truth::False : Truth::Doubt, nullptr};
}

/// How the JSON integer `v` stands to `literal`. The caller checked that `v` is an integer.
std::strong_ordering order(const Json& v, std::int64_t literal) {
    if (v.is_number_unsigned()) {
        const auto u = v.get<std::uint64_t>();
        return std::cmp_less(u, literal)      ? std::strong_ordering::less
               : std::cmp_greater(u, literal) ? std::strong_ordering::greater
                                              : std::strong_ordering::equal;
    }
    return v.get<std::int64_t>() <=> literal;
}

/// Is `v` equal to `literal`? Doubt when the two have different types.
Truth equals(const Json& v, const RuleLiteral& literal) {
    if (std::holds_alternative<std::monostate>(literal))
        return truth(v.is_null());
    if (const auto* s = std::get_if<std::string>(&literal))
        return v.is_string() ? truth(v.get_ref<const std::string&>() == *s) : Truth::Doubt;
    if (const auto* b = std::get_if<bool>(&literal))
        return v.is_boolean() ? truth(v.get<bool>() == *b) : Truth::Doubt;
    return v.is_number_integer() ? truth(order(v, std::get<std::int64_t>(literal)) == 0)
                                 : Truth::Doubt;
}

/// The value `v`, which is there, compared by `op` with `values`.
Truth compare(ConditionOp op, const Json& v, std::span<const RuleLiteral> values) {
    if (values.empty())
        return Truth::Doubt;
    const auto& first = values.front();
    const auto ordered = [&](auto holds) {
        const auto* n = std::get_if<std::int64_t>(&first);
        return n != nullptr && v.is_number_integer() ? truth(holds(order(v, *n))) : Truth::Doubt;
    };
    switch (op) {
    case ConditionOp::Equal:
        return equals(v, first);
    case ConditionOp::NotEqual: {
        const Truth same = equals(v, first);
        return same == Truth::Doubt ? same : truth(same == Truth::False);
    }
    case ConditionOp::Less:
        return ordered([](std::strong_ordering o) { return o < 0; });
    case ConditionOp::LessOrEqual:
        return ordered([](std::strong_ordering o) { return o <= 0; });
    case ConditionOp::Greater:
        return ordered([](std::strong_ordering o) { return o > 0; });
    case ConditionOp::GreaterOrEqual:
        return ordered([](std::strong_ordering o) { return o >= 0; });
    case ConditionOp::InSet: {
        Truth found = Truth::False;
        for (const auto& literal : values) {
            const Truth same = equals(v, literal);
            if (same == Truth::True)
                return same;
            if (same == Truth::Doubt)
                found = same;
        }
        return found;
    }
    case ConditionOp::kCount:
        break;
    }
    return Truth::Doubt;
}

/// Does `element` match? Doubt when it cannot be read.
Truth element_matches(const ElementMatch& m, const Json& element, VisitBudget& budget) {
    if (!budget.take() || !element.is_object())
        return Truth::Doubt;
    const Json* v = pointer_get(element, m.field.ptr);
    if (v == nullptr)
        return Truth::Doubt;
    if (v->is_null())
        return truth(std::holds_alternative<std::monostate>(m.equals));
    return equals(*v, m.equals);
}

/// The list of `m`: absent (False), not a list this evaluator reads (Doubt), or the list.
Lookup look_up_list(const ElementMatch& m, const Json& doc) {
    const Lookup at = look_up(doc, m.list);
    if (at.why != Truth::True)
        return at;
    if (at.value->is_null())
        return {};
    if (!at.value->is_array() || at.value->size() > kMaxConditionListElements)
        return {Truth::Doubt, nullptr};
    return at;
}

Truth count_holds(const Condition& c, const Json& doc, VisitBudget& budget) {
    const Lookup list = look_up_list(*c.count, doc);
    if (list.why != Truth::True)
        return list.why;
    std::int64_t n = 0;
    for (const auto& element : *list.value) {
        const Truth matches = element_matches(*c.count, element, budget);
        if (matches == Truth::Doubt)
            return matches;
        n += matches == Truth::True ? 1 : 0;
    }
    return compare(c.op, Json(n), c.values);
}

Truth condition_holds(const Condition& c, const Json& doc, VisitBudget& budget) {
    if (c.pointer.has_value() == c.count.has_value() || c.values.empty() ||
        c.op >= ConditionOp::kCount)
        return Truth::Doubt;
    if (c.count.has_value())
        return count_holds(c, doc, budget);
    const Lookup at = look_up(doc, *c.pointer);
    if (at.why != Truth::True)
        return at.why;
    if (at.value->is_null() && !std::holds_alternative<std::monostate>(c.values.front()))
        return Truth::False;
    return compare(c.op, *at.value, c.values);
}

} // namespace

Truth conditions_hold(std::span<const Condition> conditions, const nlohmann::json& doc,
                      VisitBudget& budget) {
    Truth all = Truth::True;
    for (const auto& c : conditions) {
        const Truth holds = condition_holds(c, doc, budget);
        if (holds == Truth::False)
            return holds;
        if (holds == Truth::Doubt)
            all = holds;
    }
    return all;
}

FirstMatch first_match(const ElementMatch& match, const nlohmann::json& doc, VisitBudget& budget) {
    const Lookup list = look_up_list(match, doc);
    if (list.why != Truth::True)
        return {list.why, nullptr};
    for (const auto& element : *list.value) {
        const Truth matches = element_matches(match, element, budget);
        if (matches != Truth::False)
            return {matches, matches == Truth::True ? &element : nullptr};
    }
    return {Truth::False, nullptr};
}

} // namespace yuzu::server::outbound
