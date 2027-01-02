#pragma once

/// @file outbound_conditions.hpp
/// The response condition evaluator of the outbound REST engine: whether the conditions a pack
/// declares (Condition, outbound_request_definition.hpp) hold in one JSON document, and which
/// element of a list is the first that matches. It is the one place that judges a `Condition` or an
/// `ElementMatch`: a caller that needs one calls it and does not write another. A rule's own
/// `pointer` and `literal` are judged in outbound_outcome_rules.cpp, where a value of
/// another type, and a path the document cannot hold, do not match; here both are doubt.
///
/// An answer is one of three: true, false or doubt. Doubt means the document does not let the
/// question be answered. A caller must never read doubt as true, and must not go on as if the
/// answer were false: a later rule could then say something more hopeful than the response does.
///
/// A comparison with the value at a pointer:
///   - no value there is False, for every operator, `ne` included. That is a missing key, an index
///     past the end of an array, or a null (except when the literal is null);
///   - a pointer that steps into a string, a number or a boolean, or into an array by a name
///     (anything but an index: `01` and `-` are names), is
///     Doubt: the document has another shape than the pack expects;
///   - with the null literal, `eq` is true for null and `ne` for any other value;
///   - with any other literal, a value of another JSON type is Doubt, a float included. Integers
///     compare by value, over the whole range of both int64 and uint64.
/// A count (`ElementMatch`), compared with an integer:
///   - no list there, or a null, is False. It is never a count of zero; an empty array is;
///   - a value that is not an array, a list longer than kMaxConditionListElements, or an element
///     that cannot be read is Doubt. An element can be read when it is an object that has the field
///     and the field is null or of the literal's type (any type for the null literal).
/// The first match reads elements in order and stops at the first that matches; an element that
/// cannot be read before it is Doubt, and the ones after it are not looked at.
///
/// Every element visited is taken from a VisitBudget that the caller shares over one response; a
/// spent budget is Doubt. The budget is a second line of defence: a definition that passed
/// validation reads at most kMaxConditionListsPerDefinition lists of kMaxConditionListElements
/// each, which is the whole budget and no more. For a job, its four condition sets and the rules
/// of its poll are counted together by validate_definitions. Pure: no I/O, no clock, no state, no
/// logging. Only an allocation failure throws.

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

#include "outbound_registry.hpp"
#include "outbound_request_definition.hpp"

namespace yuzu::server::outbound {

/// The answer to a condition. `Doubt` is not `False`: see the file comment.
enum class Truth : std::uint8_t { False, True, Doubt };

/// The list elements that may still be visited for one response.
class VisitBudget {
public:
    explicit VisitBudget(std::size_t visits = kMaxConditionVisits) noexcept : left_(visits) {}
    /// Takes one visit. False when none is left.
    [[nodiscard]] bool take() noexcept {
        if (left_ == 0)
            return false;
        --left_;
        return true;
    }

private:
    std::size_t left_;
};

/// Do all of `conditions` hold in `doc`? False when any is False, whatever the others are;
/// otherwise Doubt when any is Doubt; otherwise True, for no conditions as well. A condition with
/// no subject or two, no literal, or an operator outside the enum is Doubt. A caller passes
/// conditions that validate_definition accepts.
[[nodiscard]] Truth conditions_hold(std::span<const Condition> conditions,
                                    const nlohmann::json& doc, VisitBudget& budget);

/// The first element that matches. `element` is set exactly when `found` is True, and borrows from
/// the document.
struct FirstMatch {
    Truth found = Truth::Doubt;
    const nlohmann::json* element = nullptr;
};
[[nodiscard]] FirstMatch first_match(const ElementMatch& match, const nlohmann::json& doc,
                                     VisitBudget& budget);

inline constexpr ContractRow kRowsConditionOp[] = {
    {static_cast<std::uint8_t>(ConditionOp::Equal), "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::NotEqual),
     "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::Less), "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::LessOrEqual),
     "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::Greater),
     "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::GreaterOrEqual),
     "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
    {static_cast<std::uint8_t>(ConditionOp::InSet), "T-SWEEP condition op: every operator compares",
     "T-COND condition op: missing is false and another type is doubt"},
};
static_assert(rows_complete<ConditionOp>(kRowsConditionOp));

} // namespace yuzu::server::outbound
