/// @file outbound_pack.cpp
/// The pack format v1 parser and loader (PR 1.2). See outbound_pack.hpp for what it promises. The
/// parse order is fixed, so the first fault is deterministic: the strict JSON parse, the root
/// (pack_format and registry_version before the unknown-key check, so a later format reports its
/// version), the throttle declaration, the definitions in array order, validate_definitions over
/// all of them, then the evidence note. Within one object: type, unknown keys, required keys,
/// values.

#include "outbound_pack.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <initializer_list>
#include <limits>
#include <set>
#include <variant>

#include <nlohmann/json.hpp>

#include "outbound_encoders.hpp" // encode_query_value: the clean-text rule (no control byte, UTF-8)

namespace yuzu::server::outbound {

namespace {

using Json = nlohmann::json;
using Code = PackFaultCode;
using Check = std::optional<PackFault>;
template <class T> using Result = std::expected<T, PackFault>;

PackFault make_fault(Code code, std::string where) {
    return PackFault{code, std::move(where), std::string{}};
}

/// `where` plus one of this format's own key names.
std::string at_key(const std::string& where, std::string_view key) {
    return where.empty() ? std::string{key} : where + "." + std::string{key};
}

std::string at_index(const std::string& where, std::size_t i) {
    return std::format("{}[{}]", where, i);
}

/// `obj` is an object holding no key outside `allowed`. An unknown key is pack data, so `where`
/// names the object only.
Check check_keys(const Json& obj, const std::string& where,
                 std::initializer_list<std::string_view> allowed) {
    if (!obj.is_object())
        return make_fault(Code::WrongType, where);
    for (const auto& kv : obj.items()) {
        if (std::ranges::find(allowed, std::string_view{kv.key()}) == allowed.end())
            return make_fault(Code::UnknownKey, where);
    }
    return std::nullopt;
}

Check require_keys(const Json& obj, const std::string& where,
                   std::initializer_list<std::string_view> keys) {
    for (const auto key : keys) {
        if (!obj.contains(key))
            return make_fault(Code::MissingKey, at_key(where, key));
    }
    return std::nullopt;
}

/// The keys of `obj` that are listed for the object but not for the chosen type, source or carrier.
Check refuse_keys(const Json& obj, const std::string& where,
                  std::initializer_list<std::string_view> keys) {
    for (const auto key : keys) {
        if (obj.contains(key))
            return make_fault(Code::UnknownKey, where);
    }
    return std::nullopt;
}

// --- values ----------------------------------------------------------------------------------

Result<std::string> read_string(const Json& v, const std::string& where) {
    if (!v.is_string())
        return std::unexpected(make_fault(Code::WrongType, where));
    return v.get<std::string>();
}

Result<bool> read_bool(const Json& v, const std::string& where) {
    if (!v.is_boolean())
        return std::unexpected(make_fault(Code::WrongType, where));
    return v.get<bool>();
}

/// A non-negative integer of at most `max`.
Result<std::uint64_t> read_unsigned(const Json& v, const std::string& where, std::uint64_t max) {
    if (!v.is_number_integer())
        return std::unexpected(make_fault(Code::WrongType, where));
    if (!v.is_number_unsigned() || v.get<std::uint64_t>() > max)
        return std::unexpected(make_fault(Code::BadNumber, where));
    return v.get<std::uint64_t>();
}

Result<std::int64_t> read_int64(const Json& v, const std::string& where) {
    if (!v.is_number_integer())
        return std::unexpected(make_fault(Code::WrongType, where));
    if (v.is_number_unsigned() &&
        v.get<std::uint64_t>() >
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
        return std::unexpected(make_fault(Code::BadNumber, where));
    return v.get<std::int64_t>();
}

/// An enumerator by its registry name, exact case.
template <class E> Result<E> read_enum(const Json& v, const std::string& where) {
    if (!v.is_string())
        return std::unexpected(make_fault(Code::WrongType, where));
    const auto& text = v.get_ref<const std::string&>();
    for (std::size_t i = 0; i < static_cast<std::size_t>(E::kCount); ++i) {
        const auto e = static_cast<E>(i);
        if (name(e) == text)
            return e;
    }
    return std::unexpected(make_fault(Code::UnknownName, where));
}

Result<PackPointer> read_pointer(const Json& v, const std::string& where) {
    if (!v.is_string())
        return std::unexpected(make_fault(Code::WrongType, where));
    auto p = parse_pack_pointer(v.get_ref<const std::string&>());
    if (!p)
        return std::unexpected(make_fault(Code::BadPointer, where));
    return std::move(*p);
}

/// A rule literal: null, a string, a boolean or an integer that fits int64.
Result<RuleLiteral> read_literal(const Json& v, const std::string& where) {
    if (v.is_null())
        return RuleLiteral{std::monostate{}};
    if (v.is_string())
        return RuleLiteral{v.get<std::string>()};
    if (v.is_boolean())
        return RuleLiteral{v.get<bool>()};
    auto n = read_int64(v, where);
    if (!n)
        return std::unexpected(n.error());
    return RuleLiteral{*n};
}

/// A constant (a string) or a one-key placeholder, {"$var":"<name>"}, {"$wire_key":true},
/// {"$key_filter":"<field>"} or {"$job_ref":true}. The field of a key filter and the place of a
/// job reference are judged by the validator, with the position of the part. A pack that states
/// a registry version below kJobsRegistryVersion has no `$job_ref`.
Result<TemplatePart> read_part(const Json& v, const std::string& where, std::uint32_t registry) {
    if (v.is_string())
        return TemplatePart{Constant{v.get<std::string>()}};
    if (v.is_object() && v.size() == 1) {
        const auto it = v.begin();
        if (it.key() == "$var" && it->is_string())
            return TemplatePart{VariableRef{it->get<std::string>()}};
        if (it.key() == "$wire_key" && it->is_boolean() && it->get<bool>())
            return TemplatePart{WireKeyRef{}};
        if (it.key() == "$key_filter" && it->is_string())
            return TemplatePart{KeyFilter{it->get<std::string>()}};
        if (it.key() == "$job_ref" && it->is_boolean() && it->get<bool>() &&
            registry >= kJobsRegistryVersion)
            return TemplatePart{JobRef{}};
    }
    return std::unexpected(make_fault(Code::BadPart, where));
}

/// `obj[key]` read with `read` into `out`. The key is present (require_keys, or the caller's
/// own look-up).
template <class T, class Read>
Check read_into(T& out, const Json& obj, const char* key, const std::string& where, Read read) {
    auto v = read(obj.at(key), at_key(where, key));
    if (!v)
        return std::move(v.error());
    out = std::move(*v);
    return std::nullopt;
}

/// Each element of the array `v` through `element(json, where)`.
template <class Element> Check for_each(const Json& v, const std::string& where, Element element) {
    if (!v.is_array())
        return make_fault(Code::WrongType, where);
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (auto f = element(v[i], at_index(where, i)))
            return f;
    }
    return std::nullopt;
}

// --- the objects of one definition ----------------------------------------------------------

Check read_query(std::vector<QueryParam>& out, const Json& v, const std::string& where,
                 std::uint32_t registry) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(e, at, {"name", "value"}))
            return f;
        if (auto f = require_keys(e, at, {"name", "value"}))
            return f;
        QueryParam p;
        if (auto f = read_into(p.name, e, "name", at, read_string))
            return f;
        const auto part = [registry](const Json& x, const std::string& w) {
            return read_part(x, w, registry);
        };
        if (auto f = read_into(p.value, e, "value", at, part))
            return f;
        out.push_back(std::move(p));
        return std::nullopt;
    });
}

Check read_headers(std::vector<HeaderTemplate>& out, const Json& v, const std::string& where,
                   std::uint32_t registry) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(e, at, {"name", "value"}))
            return f;
        if (auto f = require_keys(e, at, {"name", "value"}))
            return f;
        HeaderTemplate h;
        if (auto f = read_into(h.name, e, "name", at, read_string))
            return f;
        if (auto f = for_each(e.at("value"), at_key(at, "value"),
                              [&](const Json& part, const std::string& pat) -> Check {
                                  auto p = read_part(part, pat, registry);
                                  if (!p)
                                      return std::move(p.error());
                                  h.value.push_back(std::move(*p));
                                  return std::nullopt;
                              }))
            return f;
        out.push_back(std::move(h));
        return std::nullopt;
    });
}

Check read_variables(std::vector<VariableSpec>& out, const Json& v, const std::string& where) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(e, at, {"name", "type", "data_class", "max_len", "min", "max"}))
            return f;
        if (auto f = require_keys(e, at, {"name", "type", "data_class"}))
            return f;
        VariableSpec s;
        if (auto f = read_into(s.name, e, "name", at, read_string))
            return f;
        if (auto f = read_into(s.type, e, "type", at, read_enum<VariableType>))
            return f;
        if (auto f = read_into(s.data_class, e, "data_class", at, read_enum<DataClass>))
            return f;
        switch (s.type) {
        case VariableType::String: {
            if (auto f = refuse_keys(e, at, {"min", "max"}))
                return f;
            if (auto f = require_keys(e, at, {"max_len"}))
                return f;
            auto n = read_unsigned(e.at("max_len"), at_key(at, "max_len"),
                                   std::numeric_limits<std::uint64_t>::max());
            if (!n)
                return std::move(n.error());
            s.max_len = static_cast<std::size_t>(*n);
            break;
        }
        case VariableType::Integer:
            if (auto f = refuse_keys(e, at, {"max_len"}))
                return f;
            if (auto f = require_keys(e, at, {"min", "max"}))
                return f;
            if (auto f = read_into(s.min, e, "min", at, read_int64))
                return f;
            if (auto f = read_into(s.max, e, "max", at, read_int64))
                return f;
            break;
        case VariableType::Boolean:
            if (auto f = refuse_keys(e, at, {"max_len", "min", "max"}))
                return f;
            break;
        case VariableType::kCount:
            return make_fault(Code::UnknownName, at_key(at, "type")); // read_enum never gives it
        }
        out.push_back(std::move(s));
        return std::nullopt;
    });
}

Result<std::uint16_t> read_status(const Json& v, const std::string& where) {
    auto n = read_unsigned(v, where, std::numeric_limits<std::uint16_t>::max());
    if (!n)
        return std::unexpected(n.error());
    return static_cast<std::uint16_t>(*n);
}

/// The `list`, `field` and `equals` keys of `obj`: the elements of a list that match.
Check read_element_match(std::optional<ElementMatch>& out, const Json& obj,
                         const std::string& where) {
    if (auto f = require_keys(obj, where, {"list", "field", "equals"}))
        return f;
    ElementMatch m;
    if (auto f = read_into(m.list, obj, "list", where, read_pointer))
        return f;
    if (auto f = read_into(m.field, obj, "field", where, read_pointer))
        return f;
    if (auto f = read_into(m.equals, obj, "equals", where, read_literal))
        return f;
    out = std::move(m);
    return std::nullopt;
}

/// The conditions of a rule. Each has `op`, one of `pointer` and `count`, and `values` for the `in`
/// operator or `value` for any other. How many there may be and which literals an operator takes
/// are the validator's.
Check read_when(std::vector<Condition>& out, const Json& v, const std::string& where) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(e, at, {"pointer", "count", "op", "value", "values"}))
            return f;
        if (auto f = require_keys(e, at, {"op"}))
            return f;
        Condition c;
        if (auto f = read_into(c.op, e, "op", at, read_enum<ConditionOp>))
            return f;
        const bool set = c.op == ConditionOp::InSet;
        const bool count = e.contains("count");
        if (auto f = refuse_keys(e, at, {set ? "value" : "values", count ? "pointer" : "count"}))
            return f;
        if (auto f = require_keys(e, at, {set ? "values" : "value", count ? "count" : "pointer"}))
            return f;
        if (count) {
            const auto count_at = at_key(at, "count");
            if (auto f = check_keys(e.at("count"), count_at, {"list", "field", "equals"}))
                return f;
            if (auto f = read_element_match(c.count, e.at("count"), count_at))
                return f;
        } else if (auto f = read_into(c.pointer, e, "pointer", at, read_pointer)) {
            return f;
        }
        const auto add = [&](const Json& literal, const std::string& literal_at) -> Check {
            auto l = read_literal(literal, literal_at);
            if (!l)
                return std::move(l.error());
            c.values.push_back(std::move(*l));
            return std::nullopt;
        };
        if (auto f = set ? for_each(e.at("values"), at_key(at, "values"), add)
                         : add(e.at("value"), at_key(at, "value")))
            return f;
        out.push_back(std::move(c));
        return std::nullopt;
    });
}

Check read_rules(std::vector<OutcomeRule>& out, const Json& v, const std::string& where,
                 std::uint32_t registry) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(
                e, at, {"status_lo", "status_hi", "pointer", "literal", "when", "outcome"}))
            return f;
        // A key the stated registry version does not have is a key it does not know.
        if (registry < kConditionsRegistryVersion) {
            if (auto f = refuse_keys(e, at, {"when"}))
                return f;
        }
        if (auto f = require_keys(e, at, {"status_lo", "status_hi", "outcome"}))
            return f;
        OutcomeRule r{0, 0, std::nullopt, std::nullopt, RuleOutcome::Ambiguous};
        if (auto f = read_into(r.status_lo, e, "status_lo", at, read_status))
            return f;
        if (auto f = read_into(r.status_hi, e, "status_hi", at, read_status))
            return f;
        if (e.contains("pointer")) {
            auto p = read_pointer(e.at("pointer"), at_key(at, "pointer"));
            if (!p)
                return std::move(p.error());
            r.pointer = std::move(*p);
        }
        if (e.contains("literal")) {
            auto l = read_literal(e.at("literal"), at_key(at, "literal"));
            if (!l)
                return std::move(l.error());
            r.literal = std::move(*l);
        }
        if (e.contains("when")) {
            if (e.at("when").is_array() && e.at("when").empty())
                return make_fault(Code::MissingKey, at_key(at, "when")); // says nothing
            if (auto f = read_when(r.when, e.at("when"), at_key(at, "when")))
                return f;
        }
        if (auto f = read_into(r.outcome, e, "outcome", at, read_enum<RuleOutcome>))
            return f;
        // A name the stated registry version does not have is a name it does not know.
        if (r.outcome == RuleOutcome::JobStarted && registry < kJobsRegistryVersion)
            return make_fault(Code::UnknownName, at_key(at, "outcome"));
        out.push_back(std::move(r));
        return std::nullopt;
    });
}

Check read_extraction(std::vector<ExtractionSpec>& out, const Json& v, const std::string& where,
                      std::uint32_t registry) {
    return for_each(v, where, [&](const Json& e, const std::string& at) -> Check {
        if (auto f = check_keys(
                e, at,
                {"name", "source", "pointer", "header", "is_reference", "list", "field", "equals"}))
            return f;
        if (auto f = require_keys(e, at, {"name", "source"}))
            return f;
        ExtractionSpec s;
        if (auto f = read_into(s.name, e, "name", at, read_string))
            return f;
        if (auto f = read_into(s.source, e, "source", at, read_enum<ExtractionSource>))
            return f;
        const bool first = s.source == ExtractionSource::FirstElement;
        if (first && registry < kConditionsRegistryVersion)
            return make_fault(Code::UnknownName, at_key(at, "source"));
        if (!first) {
            if (auto f = refuse_keys(e, at, {"list", "field", "equals"}))
                return f;
        } else if (auto f = read_element_match(s.first, e, at)) {
            return f;
        }
        if (s.source != ExtractionSource::ResponseHeader) {
            if (auto f = refuse_keys(e, at, {"header"}))
                return f;
            if (auto f = require_keys(e, at, {"pointer"}))
                return f;
            auto p = read_pointer(e.at("pointer"), at_key(at, "pointer"));
            if (!p)
                return std::move(p.error());
            s.pointer = std::move(*p);
        } else {
            if (auto f = refuse_keys(e, at, {"pointer"}))
                return f;
            if (auto f = require_keys(e, at, {"header"}))
                return f;
            if (auto f = read_into(s.header, e, "header", at, read_string))
                return f;
        }
        if (e.contains("is_reference")) {
            if (auto f = read_into(s.is_reference, e, "is_reference", at, read_bool))
                return f;
        }
        out.push_back(std::move(s));
        return std::nullopt;
    });
}

Result<GuaranteeDecl> read_dedup_guarantee(const Json& g, const std::string& where) {
    if (auto f = refuse_keys(g, where, {"probe", "settle_delay_seconds", "on_absent"}))
        return std::unexpected(std::move(*f));
    if (auto f = require_keys(g, where, {"carrier", "scope", "same_key_diff", "window_seconds"}))
        return std::unexpected(std::move(*f));
    ReceiverDedupDecl a;
    if (auto f = read_into(a.carrier, g, "carrier", where, read_enum<KeyCarrier>))
        return std::unexpected(std::move(*f));
    if (auto f = read_into(a.scope, g, "scope", where, read_enum<DedupScope>))
        return std::unexpected(std::move(*f));
    if (auto f = read_into(a.same_key_diff, g, "same_key_diff", where,
                           read_enum<SameKeyDifferentPayload>))
        return std::unexpected(std::move(*f));
    std::int64_t window = 0;
    if (auto f = read_into(window, g, "window_seconds", where, read_int64))
        return std::unexpected(std::move(*f));
    a.window = std::chrono::seconds{window};
    if (a.carrier == KeyCarrier::Header) {
        if (auto f = refuse_keys(g, where, {"body_pointer"}))
            return std::unexpected(std::move(*f));
        if (auto f = require_keys(g, where, {"header"}))
            return std::unexpected(std::move(*f));
        if (auto f = read_into(a.header, g, "header", where, read_string))
            return std::unexpected(std::move(*f));
    } else {
        if (auto f = refuse_keys(g, where, {"header"}))
            return std::unexpected(std::move(*f));
        if (auto f = require_keys(g, where, {"body_pointer"}))
            return std::unexpected(std::move(*f));
        auto p = read_pointer(g.at("body_pointer"), at_key(where, "body_pointer"));
        if (!p)
            return std::unexpected(std::move(p.error()));
        a.body_pointer = std::move(*p);
    }
    return GuaranteeDecl{std::move(a)};
}

/// Class ProbeReconcile: all five keys, no other (`body_pointer` is spelled as for a body-carried
/// dedup key). The bounds of the settle delay, the shape of the probe name and the probe's
/// existence are the validator's.
Result<GuaranteeDecl> read_probe_guarantee(const Json& g, const std::string& where) {
    if (auto f = refuse_keys(g, where,
                             {"carrier", "scope", "same_key_diff", "window_seconds", "header"}))
        return std::unexpected(std::move(*f));
    if (auto f =
            require_keys(g, where, {"body_pointer", "probe", "settle_delay_seconds", "on_absent"}))
        return std::unexpected(std::move(*f));
    ProbeReconcileDecl a;
    if (auto f = read_into(a.body_pointer, g, "body_pointer", where, read_pointer))
        return std::unexpected(std::move(*f));
    if (auto f = read_into(a.probe, g, "probe", where, read_string))
        return std::unexpected(std::move(*f));
    std::int64_t settle = 0;
    if (auto f = read_into(settle, g, "settle_delay_seconds", where, read_int64))
        return std::unexpected(std::move(*f));
    a.settle_delay = std::chrono::seconds{settle};
    if (auto f = read_into(a.on_absent, g, "on_absent", where, read_enum<OnAbsent>))
        return std::unexpected(std::move(*f));
    return GuaranteeDecl{std::move(a)};
}

Result<GuaranteeDecl> read_guarantee(const Json& g, const std::string& where) {
    if (auto f =
            check_keys(g, where,
                       {"class", "carrier", "scope", "same_key_diff", "window_seconds", "header",
                        "body_pointer", "probe", "settle_delay_seconds", "on_absent"}))
        return std::unexpected(std::move(*f));
    if (auto f = require_keys(g, where, {"class"}))
        return std::unexpected(std::move(*f));
    GuaranteeClass klass{};
    if (auto f = read_into(klass, g, "class", where, read_enum<GuaranteeClass>))
        return std::unexpected(std::move(*f));
    switch (klass) {
    case GuaranteeClass::None:
        if (auto f = refuse_keys(g, where,
                                 {"carrier", "scope", "same_key_diff", "window_seconds", "header"}))
            return std::unexpected(std::move(*f));
        if (auto f = refuse_keys(g, where, {"probe", "settle_delay_seconds", "on_absent"}))
            return std::unexpected(std::move(*f));
        if (auto f = refuse_keys(g, where, {"body_pointer"}))
            return std::unexpected(std::move(*f));
        return GuaranteeDecl{NoGuaranteeDecl{}};
    case GuaranteeClass::ReceiverDedup:
        return read_dedup_guarantee(g, where);
    case GuaranteeClass::ProbeReconcile:
        return read_probe_guarantee(g, where);
    case GuaranteeClass::kCount:
        break;
    }
    return std::unexpected(
        make_fault(Code::UnknownName, at_key(where, "class"))); // read_enum never gives it
}

/// The `matches` object of a probe read: `result_pointer` and `key_pointer` required,
/// `reference_pointer` optional. Which pointers may be the root, and where `matches` may stand, are
/// the validator's.
Check read_matches(std::optional<ProbeMatch>& out, const Json& v, const std::string& where) {
    if (auto f = check_keys(v, where, {"result_pointer", "key_pointer", "reference_pointer"}))
        return f;
    if (auto f = require_keys(v, where, {"result_pointer", "key_pointer"}))
        return f;
    ProbeMatch m;
    if (auto f = read_into(m.result_pointer, v, "result_pointer", where, read_pointer))
        return f;
    if (auto f = read_into(m.key_pointer, v, "key_pointer", where, read_pointer))
        return f;
    if (v.contains("reference_pointer")) {
        if (auto f = read_into(m.reference_pointer, v, "reference_pointer", where, read_pointer))
            return f;
    }
    out = std::move(m);
    return std::nullopt;
}

/// One of the four condition sets of a `job` object: an array read as the conditions of a rule's
/// `when`. An empty array says nothing, so it is MissingKey, as for `when`.
Check read_job_set(std::vector<Condition>& out, const Json& obj, const char* key,
                   const std::string& where) {
    const Json& set = obj.at(key);
    if (set.is_array() && set.empty())
        return make_fault(Code::MissingKey, at_key(where, key));
    return read_when(out, set, at_key(where, key));
}

/// The `job` object of a mutation that only starts a job: where the job reference is, which read of
/// the same pack asks about the job, how often and how long, and the conditions that say how the
/// job ended. Bounds, the poll's existence and where `job` may stand are the validator's.
Check read_job(std::optional<JobDecl>& out, const Json& v, const std::string& where) {
    if (auto f = check_keys(v, where,
                            {"reference", "poll", "interval_seconds", "max_wait_seconds",
                             "failed_has_no_effect", "succeeded", "failed", "running", "partial"}))
        return f;
    if (auto f = require_keys(v, where,
                              {"reference", "poll", "interval_seconds", "max_wait_seconds",
                               "succeeded", "failed", "running"}))
        return f;
    JobDecl j;
    if (auto f = read_into(j.reference, v, "reference", where, read_pointer))
        return f;
    if (auto f = read_into(j.poll, v, "poll", where, read_string))
        return f;
    std::int64_t interval = 0;
    if (auto f = read_into(interval, v, "interval_seconds", where, read_int64))
        return f;
    j.interval = std::chrono::seconds{interval};
    std::int64_t max_wait = 0;
    if (auto f = read_into(max_wait, v, "max_wait_seconds", where, read_int64))
        return f;
    j.max_wait = std::chrono::seconds{max_wait};
    if (v.contains("failed_has_no_effect")) {
        if (auto f = read_into(j.failed_has_no_effect, v, "failed_has_no_effect", where, read_bool))
            return f;
    }
    if (auto f = read_job_set(j.succeeded, v, "succeeded", where))
        return f;
    if (auto f = read_job_set(j.failed, v, "failed", where))
        return f;
    if (auto f = read_job_set(j.running, v, "running", where))
        return f;
    if (v.contains("partial")) {
        if (auto f = read_job_set(j.partial, v, "partial", where))
            return f;
    }
    out = std::move(j);
    return std::nullopt;
}

/// One definition. Bounds (lengths, counts, ranges the validator knows) are the validator's; this
/// only maps types and names, and refuses what `registry`, the version the pack states, lacks.
Check read_definition(RequestDefinition& d, const Json& v, const std::string& where,
                      std::uint32_t registry) {
    if (auto f = check_keys(v, where,
                            {"id", "effect", "method", "repeat_safe", "path_segments", "query",
                             "headers", "body_template", "variables", "rules", "not_processed",
                             "extraction", "job", "guarantee", "matches"}))
        return f;
    // A key the stated registry version does not have is a key it does not know.
    if (registry < kJobsRegistryVersion) {
        if (auto f = refuse_keys(v, where, {"job"}))
            return f;
    }
    if (auto f = require_keys(v, where, {"id", "effect", "method"}))
        return f;
    if (auto f = read_into(d.id, v, "id", where, read_string))
        return f;
    if (auto f = read_into(d.effect, v, "effect", where, read_enum<Effect>))
        return f;
    if (auto f = read_into(d.method, v, "method", where, read_enum<HttpMethod>))
        return f;
    if (v.contains("repeat_safe")) {
        if (auto f = read_into(d.repeat_safe, v, "repeat_safe", where, read_bool))
            return f;
    }
    if (v.contains("path_segments")) {
        if (auto f = for_each(v.at("path_segments"), at_key(where, "path_segments"),
                              [&](const Json& part, const std::string& at) -> Check {
                                  auto p = read_part(part, at, registry);
                                  if (!p)
                                      return std::move(p.error());
                                  d.path_segments.push_back(std::move(*p));
                                  return std::nullopt;
                              }))
            return f;
    }
    if (v.contains("query")) {
        if (auto f = read_query(d.query, v.at("query"), at_key(where, "query"), registry))
            return f;
    }
    if (v.contains("headers")) {
        if (auto f = read_headers(d.headers, v.at("headers"), at_key(where, "headers"), registry))
            return f;
    }
    if (v.contains("body_template")) {
        const Json& body = v.at("body_template");
        if (body.is_null())
            return make_fault(Code::WrongType, at_key(where, "body_template"));
        d.body_template.emplace(body);
    }
    if (v.contains("variables")) {
        if (auto f = read_variables(d.variables, v.at("variables"), at_key(where, "variables")))
            return f;
    }
    if (v.contains("rules")) {
        if (auto f = read_rules(d.rules, v.at("rules"), at_key(where, "rules"), registry))
            return f;
    }
    if (v.contains("not_processed")) {
        if (auto f = for_each(v.at("not_processed"), at_key(where, "not_processed"),
                              [&](const Json& status, const std::string& at) -> Check {
                                  auto s = read_status(status, at);
                                  if (!s)
                                      return std::move(s.error());
                                  d.not_processed.push_back(*s);
                                  return std::nullopt;
                              }))
            return f;
    }
    if (v.contains("extraction")) {
        if (auto f = read_extraction(d.extraction, v.at("extraction"), at_key(where, "extraction"),
                                     registry))
            return f;
    }
    if (v.contains("guarantee")) {
        auto g = read_guarantee(v.at("guarantee"), at_key(where, "guarantee"));
        if (!g)
            return std::move(g.error());
        d.guarantee = std::move(*g);
    }
    if (v.contains("matches")) {
        if (auto f = read_matches(d.matches, v.at("matches"), at_key(where, "matches")))
            return f;
    }
    if (v.contains("job")) {
        if (auto f = read_job(d.job, v.at("job"), at_key(where, "job")))
            return f;
    }
    return std::nullopt;
}

/// The definitions array into `out`, then validate_definitions over all of them.
Check read_definitions(std::vector<RequestDefinition>& out, const Json& v, std::uint32_t registry) {
    const std::string where = "definitions";
    if (!v.is_array())
        return make_fault(Code::WrongType, where);
    if (v.empty())
        return make_fault(Code::NoDefinitions, where);
    for (std::size_t i = 0; i < v.size(); ++i) {
        RequestDefinition d;
        if (auto f = read_definition(d, v[i], at_index(where, i), registry)) {
            // The id is carried only when it is a valid identifier.
            if (v[i].is_object() && v[i].contains("id") && v[i].at("id").is_string() &&
                is_identifier(v[i].at("id").get_ref<const std::string&>()))
                f->definition_id = v[i].at("id").get<std::string>();
            return f;
        }
        out.push_back(std::move(d));
    }
    const auto bad = validate_definitions(out);
    if (!bad)
        return std::nullopt;
    // The place of a fault of one member is relative to it, except the duplicate-id one, which
    // the validator already writes from the top.
    std::string place = bad->where;
    if (bad->index && bad->code != DefinitionFaultCode::DuplicateId)
        place = at_key(at_index(where, *bad->index), bad->where);
    return PackFault{Code::Definition, std::move(place), bad->definition_id, std::nullopt,
                     bad->code};
}

// --- throttle --------------------------------------------------------------------------------

/// True when `text` holds `word`, in any letter case.
bool holds_word(std::string_view text, std::string_view word) noexcept {
    if (word.size() > text.size())
        return false;
    for (std::size_t i = 0; i + word.size() <= text.size(); ++i) {
        if (detail::ascii_iequals(text.substr(i, word.size()), word))
            return true;
    }
    return false;
}

/// A response header name a throttle declaration may name: 1 to kMaxThrottleHeaderNameBytes
/// letters, digits and "-", not a reserved request header and not named like a credential.
bool throttle_header_ok(std::string_view h) noexcept {
    if (h.empty() || h.size() > kMaxThrottleHeaderNameBytes || header_reserved(h))
        return false;
    for (const char c : h) {
        const bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (!letter && !(c >= '0' && c <= '9') && c != '-')
            return false;
    }
    for (const std::string_view word : {"authorization", "password", "secret", "token", "bearer"}) {
        if (holds_word(h, word))
            return false;
    }
    return true;
}

/// `obj[key]` as a header name of a throttle declaration.
Check read_throttle_header(std::string& out, const Json& obj, const char* key,
                           const std::string& where) {
    if (auto f = read_into(out, obj, key, where, read_string))
        return f;
    if (!throttle_header_ok(out))
        return make_fault(Code::Throttle, at_key(where, key));
    return std::nullopt;
}

/// The optional root `throttle` object: at least one of `limit` and `remaining`, each a header
/// name; `reset`, required with them, an object `{header, form}`; `scope`, optional. The names
/// that are given must differ from each other, in any letter case.
Check read_throttle_decl(std::optional<BudgetHeaders>& out, const Json& root) {
    if (!root.contains("throttle"))
        return std::nullopt;
    const std::string where = "throttle";
    const Json& t = root.at("throttle");
    if (auto f = check_keys(t, where, {"limit", "remaining", "reset", "scope"}))
        return f;
    if (!t.contains("limit") && !t.contains("remaining"))
        return make_fault(Code::Throttle, where); // a reset or a scope alone declares no count
    if (auto f = require_keys(t, where, {"reset"}))
        return f;
    BudgetHeaders b;
    if (t.contains("limit")) {
        if (auto f = read_throttle_header(b.limit, t, "limit", where))
            return f;
    }
    if (t.contains("remaining")) {
        if (auto f = read_throttle_header(b.remaining, t, "remaining", where))
            return f;
    }
    const std::string reset_at = at_key(where, "reset");
    const Json& r = t.at("reset");
    if (auto f = check_keys(r, reset_at, {"header", "form"}))
        return f;
    if (auto f = require_keys(r, reset_at, {"header", "form"}))
        return f;
    if (auto f = read_throttle_header(b.reset, r, "header", reset_at))
        return f;
    if (auto f = read_into(b.form, r, "form", reset_at, read_enum<ResetForm>))
        return f;
    if (t.contains("scope")) {
        if (auto f = read_into(b.scope, t, "scope", where, read_enum<ThrottleScope>))
            return f;
    }
    const auto same = [](const std::string& a, const std::string& c) {
        return !a.empty() && detail::ascii_iequals(a, c);
    };
    if (same(b.limit, b.remaining) || same(b.limit, b.reset) || same(b.remaining, b.reset))
        return make_fault(Code::Throttle, where);
    out = std::move(b);
    return std::nullopt;
}

// --- evidence --------------------------------------------------------------------------------

/// A note's text: 1 to `max` bytes of well-formed UTF-8 without control bytes.
Check read_note_text(std::string& out, const Json& obj, const char* key, const std::string& where,
                     std::size_t max) {
    if (auto f = read_into(out, obj, key, where, read_string))
        return f;
    if (out.empty() || out.size() > max || !encode_query_value(out).has_value())
        return make_fault(Code::EvidenceInvalid, at_key(where, key));
    return std::nullopt;
}

/// The evidence object and whether the definitions match it: a definition of class ReceiverDedup
/// needs `evidence.receiver_dedup`, and a note nothing claims is refused.
Check read_evidence(std::optional<EvidenceNote>& out, const Json& root,
                    std::span<const RequestDefinition> definitions) {
    const std::string note_at = "evidence.receiver_dedup";
    if (root.contains("evidence")) {
        const Json& ev = root.at("evidence");
        if (auto f = check_keys(ev, "evidence", {"receiver_dedup"}))
            return f;
        if (ev.contains("receiver_dedup")) {
            const Json& n = ev.at("receiver_dedup");
            if (auto f = check_keys(n, note_at, {"source", "reference", "note"}))
                return f;
            if (auto f = require_keys(n, note_at, {"source", "reference", "note"}))
                return f;
            EvidenceNote note{EvidenceSource::VendorDocumentation, {}, {}};
            if (auto f = read_into(note.source, n, "source", note_at, read_enum<EvidenceSource>))
                return f;
            if (auto f = read_note_text(note.reference, n, "reference", note_at,
                                        kMaxEvidenceReferenceBytes))
                return f;
            if (auto f = read_note_text(note.note, n, "note", note_at, kMaxEvidenceNoteBytes))
                return f;
            out = std::move(note);
        }
    }
    const bool claimed = std::ranges::any_of(definitions, [](const RequestDefinition& d) {
        return d.guarantee.has_value() && std::holds_alternative<ReceiverDedupDecl>(*d.guarantee);
    });
    if (claimed && !out)
        return make_fault(Code::EvidenceMissing, note_at);
    if (!claimed && out)
        return make_fault(Code::EvidenceUnused, note_at);
    return std::nullopt;
}

// --- the root --------------------------------------------------------------------------------

/// pack_format and registry_version, judged before the unknown-key check. The registry version goes
/// into `out`.
Check check_versions(std::uint32_t& out, const Json& root) {
    if (!root.is_object())
        return make_fault(Code::WrongType, std::string{});
    if (auto f = require_keys(root, std::string{}, {"pack_format"}))
        return f;
    const Json& format = root.at("pack_format");
    if (!format.is_number_integer())
        return make_fault(Code::WrongType, "pack_format");
    if (!format.is_number_unsigned() || format.get<std::uint64_t>() != kPackFormatVersion)
        return make_fault(Code::PackFormatVersion, "pack_format");
    if (auto f = require_keys(root, std::string{}, {"registry_version"}))
        return f;
    const Json& registry = root.at("registry_version");
    if (!registry.is_number_integer())
        return make_fault(Code::WrongType, "registry_version");
    if (registry.is_number_unsigned() && registry.get<std::uint64_t>() > kOutboundRegistryVersion)
        return make_fault(Code::RegistryVersionTooNew, "registry_version");
    if (!registry.is_number_unsigned() ||
        registry.get<std::uint64_t>() < kMinOutboundRegistryVersion)
        return make_fault(Code::RegistryVersionTooOld, "registry_version");
    out = static_cast<std::uint32_t>(registry.get<std::uint64_t>());
    return std::nullopt;
}

} // namespace

std::expected<Pack, PackFault> parse_pack(std::string_view bytes) {
    try {
        const auto doc = parse_strict(bytes, kMaxPackBytes);
        if (!doc)
            return std::unexpected(
                PackFault{Code::Json, std::string{}, std::string{}, doc.error()});
        const Json& root = *doc;
        Pack pack;
        if (auto f = check_versions(pack.registry_version_, root))
            return std::unexpected(std::move(*f));
        if (auto f = check_keys(root, std::string{},
                                {"pack_format", "registry_version", "name", "version", "throttle",
                                 "evidence", "definitions"}))
            return std::unexpected(std::move(*f));
        if (auto f = require_keys(root, std::string{}, {"name", "version", "definitions"}))
            return std::unexpected(std::move(*f));

        if (auto f = read_into(pack.name_, root, "name", std::string{}, read_string))
            return std::unexpected(std::move(*f));
        if (!is_identifier(pack.name_))
            return std::unexpected(make_fault(Code::BadName, "name"));
        const auto version =
            read_unsigned(root.at("version"), "version", std::numeric_limits<std::uint32_t>::max());
        if (!version)
            return std::unexpected(version.error());
        if (*version == 0)
            return std::unexpected(make_fault(Code::BadNumber, "version"));
        pack.version_ = static_cast<std::uint32_t>(*version);

        if (auto f = read_throttle_decl(pack.throttle_, root))
            return std::unexpected(std::move(*f));
        if (auto f =
                read_definitions(pack.definitions_, root.at("definitions"), pack.registry_version_))
            return std::unexpected(std::move(*f));
        if (auto f = read_evidence(pack.receiver_dedup_evidence_, root, pack.definitions_))
            return std::unexpected(std::move(*f));
        const auto digest = sha256_bytes(bytes);
        if (!digest)
            return std::unexpected(PackFault{Code::Internal, std::string{}, std::string{}});
        pack.digest_ = *digest;
        return pack;
    } catch (const std::exception&) {
        return std::unexpected(PackFault{Code::Internal, std::string{}, std::string{}});
    }
}

std::expected<std::vector<Pack>, PackLoadFault>
load_packs(std::span<const std::pair<std::string, std::string>> embedded) {
    std::vector<Pack> packs;
    std::set<std::string> names;
    packs.reserve(embedded.size());
    for (const auto& [file, bytes] : embedded) {
        auto pack = parse_pack(bytes);
        if (!pack)
            return std::unexpected(PackLoadFault{file, std::move(pack.error())});
        if (!names.insert(pack->name()).second)
            return std::unexpected(
                PackLoadFault{file, make_fault(Code::DuplicatePackName, "name")});
        packs.push_back(std::move(*pack));
    }
    return packs;
}

const RequestDefinition* DefinitionCatalogue::find(std::string_view pack,
                                                   std::string_view id) const noexcept {
    const Pack* found = find_pack(pack);
    if (found == nullptr)
        return nullptr;
    for (const auto& def : found->definitions()) {
        if (def.id == id)
            return &def;
    }
    return nullptr;
}

const Pack* DefinitionCatalogue::find_pack(std::string_view name) const noexcept {
    for (const auto& p : packs_) {
        if (p.name() == name)
            return &p;
    }
    return nullptr;
}

} // namespace yuzu::server::outbound
