/// @file outbound_request_definition.cpp
/// Validation of a request definition (PR 1.1b). See outbound_request_definition.hpp for what it
/// guarantees. Checks run in a fixed order, so the first fault is deterministic: identity and
/// shape, variables, path, query, headers, body template, unused variables, outcome rules,
/// extraction, probe match, guarantee, job. The rules that need the whole set (a class
/// ProbeReconcile mutation names a probe read of the set, a job names a poll read of the set) run
/// in validate_definitions.

#include "outbound_request_definition.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <expected>
#include <format>
#include <ranges>
#include <set>
#include <unordered_map>
#include <unordered_set>

#include "outbound_encoders.hpp"

namespace yuzu::server::outbound {

namespace {

using Code = DefinitionFaultCode;
using Json = nlohmann::json;

static_assert(std::variant_size_v<TemplatePart> == 5,
              "check_part, check_query and check_headers refuse a kind they do not accept: review "
              "them when a kind is added");

struct Fail {
    Code code;
    std::string where;
};
using Check = std::optional<Fail>;

Check fail(Code code, std::string where) {
    return Fail{code, std::move(where)};
}

/// Well-formed UTF-8 with no control byte: the text rule for a constant in a query value, the
/// body or a rule literal. It is the query value encoder's own acceptance rule.
bool is_clean_text(std::string_view s) {
    return encode_query_value(s).has_value();
}

/// A pointer built by hand (not by parse_pack_pointer) whose two halves disagree, or whose text
/// is too long or not clean, is refused.
bool pointer_ok(const PackPointer& p) {
    return p.text.size() <= kMaxConstantBytes && is_clean_text(p.text) &&
           p.ptr.to_string() == p.text;
}

bool meets(const OutcomeRule& r, unsigned lo, unsigned hi) noexcept {
    return r.status_lo <= hi && r.status_hi >= lo;
}

bool within(const OutcomeRule& r, unsigned lo, unsigned hi) noexcept {
    return r.status_lo >= lo && r.status_hi <= hi;
}

/// The variables of a definition by name.
using VarTable = std::unordered_map<std::string_view, const VariableSpec*>;

/// What validation knows about the definition while it checks one part of it.
struct Ctx {
    Ctx(const RequestDefinition& d, VarTable v) : def(d), vars(std::move(v)) {
        if (d.guarantee.has_value()) {
            if (const auto* dedup = std::get_if<ReceiverDedupDecl>(&*d.guarantee))
                key_in_body = dedup->carrier == KeyCarrier::BodyPointer;
            else
                key_in_body = std::holds_alternative<ProbeReconcileDecl>(*d.guarantee);
        }
        job_poll_shape = d.effect == Effect::Read && d.method == HttpMethod::Get &&
                         d.variables.empty() && !d.matches.has_value();
    }

    const RequestDefinition& def;
    VarTable vars;
    /// A receiver-dedup mutation whose key is carried in the body, or a probe-and-reconcile
    /// mutation (its key is always in the body): the only kinds that may hold a wire key, as a
    /// whole path segment or at the declared body pointer. A header-carrier mutation may not
    /// (refused until a pack needs it).
    bool key_in_body = false;
    /// A GET read with no variables and no `matches`: the only kind of definition that may hold a
    /// job reference.
    bool job_poll_shape = false;
    /// The variables a path, query, header or body placeholder names, noted as they are checked.
    mutable std::unordered_set<std::string_view> used;
};

enum class Pos : std::uint8_t { Path, Query, Header };

/// Most bytes a variable's value can take in a header or path, counted before encoding.
std::size_t worst_case_bytes(const VariableSpec& v) noexcept {
    switch (v.type) {
    case VariableType::String:
        return v.max_len;
    case VariableType::Integer:
        return 20; // "-9223372036854775808"
    case VariableType::Boolean:
        return 5; // "false"
    case VariableType::kCount:
        break;
    }
    return kMaxHeaderValueBytes + 1; // fail closed: an unknown type is too long for any header
}

Check check_constant(const Constant& c, Pos pos, const std::string& where) {
    if (c.text.size() > kMaxConstantBytes)
        return fail(Code::BadConstant, where);
    switch (pos) {
    case Pos::Path: {
        // ".." anywhere, as the renderer refuses it.
        const bool dot = c.text == "." || c.text.find("..") != std::string::npos;
        const bool plain = !c.text.empty() && std::ranges::all_of(c.text, [](char ch) {
            return is_unreserved(static_cast<unsigned char>(ch));
        });
        return (plain && !dot) ? std::nullopt : fail(Code::BadPathConstant, where);
    }
    case Pos::Query:
        return is_clean_text(c.text) ? std::nullopt : fail(Code::BadConstant, where);
    case Pos::Header:
        // The edge-space rule belongs to the whole value (checked by the caller), so probe the
        // constant between two visible bytes: this refuses control and non-ASCII bytes only.
        return check_header_value("x" + c.text + "x").has_value() ? std::nullopt
                                                                  : fail(Code::BadConstant, where);
    }
    return fail(Code::Unimplemented, where);
}

Check check_part(const TemplatePart& part, Pos pos, const Ctx& ctx, const std::string& where) {
    if (const auto* c = std::get_if<Constant>(&part))
        return check_constant(*c, pos, where);
    if (const auto* v = std::get_if<VariableRef>(&part)) {
        const auto it = ctx.vars.find(v->name);
        if (it == ctx.vars.end())
            return fail(Code::BadPlaceholder, where);
        // Personal data may not be a path segment or a query value.
        if (it->second->data_class == DataClass::Personal &&
            (pos == Pos::Path || pos == Pos::Query))
            return fail(Code::BadVariable, where);
        ctx.used.insert(it->first);
        return std::nullopt;
    }
    if (std::holds_alternative<WireKeyRef>(part)) {
        // Only as a whole path segment of a mutation whose key is carried in the body
        // (receiver-dedup or probe-and-reconcile). Deliberately refused for the header carrier
        // until a pack needs it.
        return (pos == Pos::Path && ctx.key_in_body) ? std::nullopt
                                                     : fail(Code::WireKeyWithoutClass, where);
    }
    if (const auto* k = std::get_if<KeyFilter>(&part)) {
        // Only the whole value of a query parameter of a probe read, and only a plain column name.
        return (pos == Pos::Query && ctx.def.matches.has_value() && is_key_filter_field(k->field))
                   ? std::nullopt
                   : fail(Code::KeyFilterFault, where);
    }
    if (std::holds_alternative<JobRef>(part)) {
        // Only a whole path segment or a whole query value of a job poll read, never a header.
        return (pos != Pos::Header && ctx.job_poll_shape) ? std::nullopt
                                                          : fail(Code::JobRefFault, where);
    }
    return fail(Code::BadPlaceholder, where); // a variant with no value
}

// --- identity, shape and variables -----------------------------------------------------------

Check check_shape(const RequestDefinition& d) {
    if (!is_identifier(d.id))
        return fail(Code::BadId, "id");
    if (d.effect >= Effect::kCount || d.method >= HttpMethod::kCount)
        return fail(Code::BadMethodForEffect, "effect");
    const bool mutation = d.effect == Effect::Mutation;
    const bool read_method = d.method == HttpMethod::Get || d.method == HttpMethod::Head;
    if (mutation == read_method)
        return fail(Code::BadMethodForEffect, "method");
    const bool takes_body = d.method == HttpMethod::Post || d.method == HttpMethod::Put ||
                            d.method == HttpMethod::Patch;
    if (d.body_template.has_value() && !takes_body)
        return fail(Code::BodyNotAllowed, "body_template");
    // A probe read is a GET with no variables: nothing a submitter supplied can reach it.
    if (d.matches.has_value() && (d.method != HttpMethod::Get || !d.variables.empty()))
        return fail(Code::ProbeMatchFault, "matches");
    if (d.job.has_value() && !mutation)
        return fail(Code::JobFault, "job");
    if (!mutation) {
        if (d.guarantee.has_value())
            return fail(Code::ReadWithClass, "guarantee");
        if (d.repeat_safe)
            return fail(Code::RepeatSafeOnRead, "repeat_safe");
        return std::nullopt;
    }
    if (d.guarantee.has_value() && d.repeat_safe)
        return fail(Code::ClassAndRepeatSafe, "repeat_safe");
    if (!d.guarantee.has_value() && !d.repeat_safe)
        return fail(Code::MutationWithoutClass, "guarantee");
    return std::nullopt;
}

/// One variable's type-specific bounds: the dispatch over VariableType.
Check check_variable_type(const VariableSpec& v, const std::string& where) {
    switch (v.type) {
    case VariableType::String:
        if (v.max_len < 1 || v.max_len > kMaxStringVariableBytes)
            return fail(Code::BoundOutOfRange, where + ".max_len");
        return std::nullopt;
    case VariableType::Integer:
        if (v.min > v.max)
            return fail(Code::BoundOutOfRange, where + ".min");
        return std::nullopt;
    case VariableType::Boolean:
        return std::nullopt;
    case VariableType::kCount:
        break;
    }
    return fail(Code::Unimplemented, where + ".type");
}

/// Checks the variables and returns them by name.
std::expected<VarTable, Fail> check_variables(const RequestDefinition& d) {
    const auto& vars = d.variables;
    if (vars.size() > kMaxVariablesPerDefinition)
        return std::unexpected(Fail{Code::TooManyVariables, "variables"});
    VarTable table;
    for (std::size_t i = 0; i < vars.size(); ++i) {
        const auto& v = vars[i];
        const auto where = std::format("variables[{}]", i);
        if (!is_identifier(v.name) || v.type >= VariableType::kCount ||
            v.data_class >= DataClass::kCount)
            return std::unexpected(Fail{Code::BadVariable, where});
        if (!table.emplace(v.name, &v).second)
            return std::unexpected(Fail{Code::DuplicateVariable, where + ".name"});
        if (auto f = check_variable_type(v, where))
            return std::unexpected(std::move(*f));
    }
    return table;
}

// --- path, query, headers --------------------------------------------------------------------

Check check_path(const Ctx& ctx) {
    const auto& segs = ctx.def.path_segments;
    if (segs.size() > kMaxTemplateEntries)
        return fail(Code::TooManyEntries, "path_segments");
    std::size_t wire_keys = 0;
    for (std::size_t i = 0; i < segs.size(); ++i) {
        const auto where = std::format("path_segments[{}]", i);
        if (auto f = check_part(segs[i], Pos::Path, ctx, where))
            return f;
        if (std::holds_alternative<WireKeyRef>(segs[i]) && ++wire_keys > 1)
            return fail(Code::KeyPointerFault, where);
    }
    return std::nullopt;
}

/// Do two query names read the same? They do when they are equal after ASCII case-folding and
/// after reading `.`, `-` and space as `_`: a receiver may merge such names into one parameter.
/// A space is refused earlier as a bad name, so only `.` and `-` can reach here today.
bool query_names_repeat(std::string_view a, std::string_view b) noexcept {
    const auto fold = [](char c) noexcept {
        return (c == '.' || c == '-' || c == ' ') ? '_' : detail::ascii_lower(c);
    };
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (fold(a[i]) != fold(b[i]))
            return false;
    }
    return true;
}

Check check_query(const Ctx& ctx) {
    const auto& params = ctx.def.query;
    if (params.size() > kMaxTemplateEntries)
        return fail(Code::TooManyEntries, "query");
    for (std::size_t i = 0; i < params.size(); ++i) {
        const auto& p = params[i];
        const auto where = std::format("query[{}]", i);
        if (p.name.size() > kMaxConstantBytes || !check_query_name(p.name).has_value())
            return fail(Code::BadQueryName, where + ".name");
        for (std::size_t j = 0; j < i; ++j) {
            if (query_names_repeat(params[j].name, p.name))
                return fail(Code::DuplicateQueryName, where + ".name");
        }
        if (auto f = check_part(p.value, Pos::Query, ctx, where + ".value"))
            return f;
    }
    if (ctx.def.matches.has_value()) {
        // Exactly one key filter: none finds nothing, two name two keys. A key filter on a
        // definition without `matches` was refused above.
        const auto filters = std::ranges::count_if(
            params, [](const QueryParam& p) { return std::holds_alternative<KeyFilter>(p.value); });
        if (filters != 1)
            return fail(Code::KeyFilterFault, "query");
    }
    return std::nullopt;
}

Check check_headers(const Ctx& ctx) {
    const auto& headers = ctx.def.headers;
    if (headers.size() > kMaxTemplateEntries)
        return fail(Code::TooManyEntries, "headers");
    for (std::size_t i = 0; i < headers.size(); ++i) {
        const auto& h = headers[i];
        const auto where = std::format("headers[{}]", i);
        if (!is_request_header_name(h.name))
            return fail(Code::BadHeaderName, where + ".name");
        if (header_reserved(h.name))
            return fail(Code::ReservedHeader, where + ".name");
        for (std::size_t j = 0; j < i; ++j) {
            if (detail::ascii_iequals(headers[j].name, h.name))
                return fail(Code::DuplicateHeader, where + ".name");
        }
        if (h.value.size() > kMaxHeaderValueParts)
            return fail(Code::TooManyEntries, where + ".value");
        std::size_t worst = 0;
        for (std::size_t j = 0; j < h.value.size(); ++j) {
            const auto part_where = std::format("{}.value[{}]", where, j);
            if (auto f = check_part(h.value[j], Pos::Header, ctx, part_where))
                return f;
            if (const auto* c = std::get_if<Constant>(&h.value[j]))
                worst += c->text.size();
            else if (const auto* v = std::get_if<VariableRef>(&h.value[j]))
                worst += worst_case_bytes(*ctx.vars.at(v->name));
            else
                return fail(Code::BadPlaceholder, part_where); // check_part refused it already
        }
        // The value as concatenated may not start or end with a space. The first and last parts
        // that are not an empty constant decide: a constant there is checked here, a variable
        // is checked when it is rendered.
        const auto not_empty = [](const TemplatePart& part) {
            const auto* c = std::get_if<Constant>(&part);
            return c == nullptr || !c->text.empty();
        };
        const auto first = std::ranges::find_if(h.value, not_empty);
        const auto last = std::ranges::find_if(h.value | std::views::reverse, not_empty);
        if (first != h.value.end()) {
            const auto* head = std::get_if<Constant>(&*first);
            const auto* tail = std::get_if<Constant>(&*last);
            if ((head && head->text.front() == ' ') || (tail && tail->text.back() == ' '))
                return fail(Code::BadConstant, where + ".value");
        }
        if (worst > kMaxHeaderValueBytes)
            return fail(Code::BoundOutOfRange, where + ".value");
    }
    return std::nullopt;
}

/// A job reference stands once in a definition. A header part that holds one was refused by
/// check_headers, which runs before this.
Check check_job_ref_count(const RequestDefinition& d) {
    std::size_t refs = 0;
    for (std::size_t i = 0; i < d.path_segments.size(); ++i) {
        if (std::holds_alternative<JobRef>(d.path_segments[i]) && ++refs > 1)
            return fail(Code::JobRefFault, std::format("path_segments[{}]", i));
    }
    for (std::size_t i = 0; i < d.query.size(); ++i) {
        if (std::holds_alternative<JobRef>(d.query[i].value) && ++refs > 1)
            return fail(Code::JobRefFault, std::format("query[{}].value", i));
    }
    return std::nullopt;
}

// --- body template ---------------------------------------------------------------------------

/// What walking the body template found.
struct BodyFacts {
    std::size_t values = 0;
    std::size_t wire_keys = 0;                        ///< how many {"$wire_key":true} there are
    std::optional<Json::json_pointer> first_wire_key; ///< where the first one sits
};

Json::json_pointer pointer_of(const std::vector<std::string>& tokens) {
    std::string text;
    for (const auto& t : tokens) {
        text.push_back('/');
        for (const char c : t) {
            if (c == '~')
                text += "~0";
            else if (c == '/')
                text += "~1";
            else
                text.push_back(c);
        }
    }
    return Json::json_pointer{text};
}

/// Walks the body template once, counting its values and wire keys, noting where the first wire
/// key sits, and stopping once the serialised size is certainly over kMaxRequestBodyBytes.
struct BodyWalker {
    const Ctx& ctx;
    BodyFacts facts;
    std::vector<std::string> at; ///< the tokens of the pointer to the value being visited
    /// A lower bound of the compact serialised size: escapes, commas and long numbers are not
    /// counted, so it never exceeds dump().size().
    std::size_t bound = 0;

    Check walk(const Json& j, std::size_t depth);
    Check grow(std::size_t n) {
        bound += n;
        return bound > kMaxRequestBodyBytes ? fail(Code::BodyTemplateFault, "body_template")
                                            : std::nullopt;
    }
};

Check BodyWalker::walk(const Json& j, std::size_t depth) {
    constexpr auto kWhere = "body_template";
    if (++facts.values > kMaxJsonValues)
        return fail(Code::BodyTemplateFault, kWhere);
    if (j.is_string()) {
        const auto& s = j.get_ref<const std::string&>();
        if (s.size() > kMaxConstantBytes || !is_clean_text(s))
            return fail(Code::BodyTemplateFault, kWhere);
        return grow(s.size() + 2);
    }
    if (j.is_null())
        return grow(4);
    if (j.is_boolean())
        return grow(j.get<bool>() ? 4 : 5);
    if (j.is_number_integer() || j.is_number_unsigned())
        return grow(1);
    if (j.is_number_float())
        return std::isfinite(j.get<double>()) ? grow(1) : fail(Code::BodyTemplateFault, kWhere);
    if (j.is_array()) {
        if (depth + 1 > static_cast<std::size_t>(kMaxJsonDepth))
            return fail(Code::BodyTemplateFault, kWhere);
        if (auto f = grow(2))
            return f;
        for (std::size_t i = 0; i < j.size(); ++i) {
            at.push_back(std::to_string(i));
            auto f = walk(j[i], depth + 1);
            at.pop_back();
            if (f)
                return f;
        }
        return std::nullopt;
    }
    if (!j.is_object())
        return fail(Code::BodyTemplateFault, kWhere); // binary, discarded
    if (depth + 1 > static_cast<std::size_t>(kMaxJsonDepth))
        return fail(Code::BodyTemplateFault, kWhere);
    if (auto f = grow(2))
        return f;
    bool has_dollar_key = false;
    for (const auto& kv : j.items())
        has_dollar_key = has_dollar_key || (!kv.key().empty() && kv.key().front() == '$');
    if (has_dollar_key) {
        // A placeholder is an object with exactly one key, and it stands for a whole leaf.
        if (j.size() != 1)
            return fail(Code::BadPlaceholder, kWhere);
        const auto it = j.begin();
        if (it.key() == "$var") {
            if (!it->is_string())
                return fail(Code::BadPlaceholder, kWhere);
            const auto var = ctx.vars.find(it->get_ref<const std::string&>());
            if (var == ctx.vars.end())
                return fail(Code::BadPlaceholder, kWhere);
            ctx.used.insert(var->first);
            return grow(it.key().size() + 3 + var->first.size() + 2);
        }
        if (it.key() == "$wire_key") {
            if (!it->is_boolean() || !it->get<bool>())
                return fail(Code::BadPlaceholder, kWhere);
            if (!ctx.key_in_body)
                return fail(Code::WireKeyWithoutClass, kWhere);
            if (facts.wire_keys++ == 0)
                facts.first_wire_key = pointer_of(at);
            return grow(it.key().size() + 3 + 4);
        }
        if (it.key() == "$request_id") {
            if (!it->is_boolean() || !it->get<bool>())
                return fail(Code::BadPlaceholder, kWhere);
            return grow(it.key().size() + 3 + 4);
        }
        if (it.key() == "$job_ref") // a job reference is never a body leaf
            return fail(Code::JobRefFault, kWhere);
        return fail(Code::BadPlaceholder, kWhere);
    }
    for (const auto& kv : j.items()) {
        if (kv.key().size() > kMaxConstantBytes || !is_clean_text(kv.key()))
            return fail(Code::BodyTemplateFault, kWhere);
        if (auto f = grow(kv.key().size() + 3))
            return f;
        at.push_back(kv.key());
        auto f = walk(kv.value(), depth + 1);
        at.pop_back();
        if (f)
            return f;
    }
    return std::nullopt;
}

/// Checks the body template and returns what the walk found.
std::expected<BodyFacts, Fail> check_body(const Ctx& ctx) {
    if (!ctx.def.body_template.has_value())
        return BodyFacts{};
    BodyWalker walker{ctx, {}, {}, 0};
    if (auto f = walker.walk(*ctx.def.body_template, 0))
        return std::unexpected(std::move(*f));
    // Every string and key was checked as clean UTF-8 above, so dump() cannot refuse the text.
    try {
        if (ctx.def.body_template->dump().size() > kMaxRequestBodyBytes)
            return std::unexpected(Fail{Code::BodyTemplateFault, "body_template"});
    } catch (const Json::exception&) {
        return std::unexpected(Fail{Code::BodyTemplateFault, "body_template"});
    }
    return std::move(walker.facts);
}

/// Every declared variable is named by some placeholder. Run after the path, query, header and body
/// checks, which note the names.
Check check_variables_used(const Ctx& ctx) {
    for (std::size_t i = 0; i < ctx.def.variables.size(); ++i) {
        if (!ctx.used.contains(ctx.def.variables[i].name))
            return fail(Code::UnusedVariable, std::format("variables[{}].name", i));
    }
    return std::nullopt;
}

// --- response conditions ----------------------------------------------------------------------

/// A string literal is at most kMaxConstantBytes of clean text; every other literal is as it is.
bool literal_ok(const RuleLiteral& v) {
    const auto* text = std::get_if<std::string>(&v);
    return text == nullptr || (text->size() <= kMaxConstantBytes && is_clean_text(*text));
}

/// The list may be the root (a body that is an array); the field may not (an element is an object).
bool element_match_ok(const ElementMatch& m) {
    return pointer_ok(m.list) && pointer_ok(m.field) && !m.field.text.empty() &&
           literal_ok(m.equals);
}

/// The literals `op` takes: one integer for an ordered comparison and for any count, one literal of
/// any type for `eq` and `ne`, and 1 to kMaxConditionSetLiterals of one type, null excluded, for
/// `in`, which a count does not take.
bool literals_ok(ConditionOp op, bool count, const std::vector<RuleLiteral>& values) {
    if (values.empty() || !std::ranges::all_of(values, literal_ok))
        return false;
    const auto& first = values.front();
    switch (op) {
    case ConditionOp::Equal:
    case ConditionOp::NotEqual:
        return values.size() == 1 && (!count || std::holds_alternative<std::int64_t>(first));
    case ConditionOp::Less:
    case ConditionOp::LessOrEqual:
    case ConditionOp::Greater:
    case ConditionOp::GreaterOrEqual:
        return values.size() == 1 && std::holds_alternative<std::int64_t>(first);
    case ConditionOp::InSet:
        return !count && values.size() <= kMaxConditionSetLiterals &&
               !std::holds_alternative<std::monostate>(first) &&
               std::ranges::all_of(
                   values, [&](const RuleLiteral& v) { return v.index() == first.index(); });
    case ConditionOp::kCount:
        break;
    }
    return false;
}

bool condition_ok(const Condition& c) {
    if (c.pointer.has_value() == c.count.has_value())
        return false;
    if (c.pointer.has_value() ? !pointer_ok(*c.pointer) : !element_match_ok(*c.count))
        return false;
    return literals_ok(c.op, c.count.has_value(), c.values);
}

/// Does `c` name a value the vendor sent, as a rejection of a success status needs?
bool pins_a_value(const Condition& c) noexcept {
    return c.pointer.has_value() && (c.op == ConditionOp::Equal || c.op == ConditionOp::InSet);
}

/// Does `c` pin a value the vendor sent: a `when` on a pointer that is `eq` or `in` a value that is
/// not null? A bare pointer, `ne`, an ordered comparison, a count and a null pin none.
bool pins_a_sent_value(const Condition& c) noexcept {
    return pins_a_value(c) && !c.values.empty() &&
           !std::holds_alternative<std::monostate>(c.values.front());
}

/// Does `r` pin a value the vendor sent: a literal that is not null, or one condition that does?
bool rule_pins_a_sent_value(const OutcomeRule& r) noexcept {
    if (r.literal.has_value() && !std::holds_alternative<std::monostate>(*r.literal))
        return true;
    return std::ranges::any_of(r.when, pins_a_sent_value);
}

/// The lists the conditions and the extractions of `d` read, together: see
/// kMaxConditionListsPerDefinition. The fault names the rules when they alone are over it.
Check check_list_reads(const RequestDefinition& d) {
    std::size_t lists = 0;
    for (const auto& r : d.rules)
        lists += static_cast<std::size_t>(
            std::ranges::count_if(r.when, [](const Condition& c) { return c.count.has_value(); }));
    const char* where = lists > kMaxConditionListsPerDefinition ? "rules" : "extraction";
    lists += static_cast<std::size_t>(std::ranges::count_if(
        d.extraction, [](const ExtractionSpec& e) { return e.first.has_value(); }));
    return lists > kMaxConditionListsPerDefinition ? fail(Code::ConditionFault, where)
                                                   : std::nullopt;
}

// --- outcome rules, not-processed statuses, extraction ---------------------------------------

/// `has_job`: the definition declares a job, which is the only place `job_started` may stand.
Check check_rule(const OutcomeRule& r, bool mutation, bool has_job, const std::string& where) {
    if (r.status_lo < 100 || r.status_hi > 599 || r.status_lo > r.status_hi)
        return fail(Code::RuleRange, where);
    if (r.literal.has_value() && !r.pointer.has_value())
        return fail(Code::LiteralWithoutPointer, where);
    if (r.pointer.has_value() && !pointer_ok(*r.pointer))
        return fail(Code::BadPointer, where + ".pointer");
    if (r.literal.has_value() && !literal_ok(*r.literal))
        return fail(Code::BadConstant, where + ".literal");
    if (r.when.size() > kMaxConditionsPerRule)
        return fail(Code::ConditionFault, where + ".when");
    for (std::size_t i = 0; i < r.when.size(); ++i) {
        if (!condition_ok(r.when[i]))
            return fail(Code::ConditionFault, std::format("{}.when[{}]", where, i));
    }
    if (r.outcome >= RuleOutcome::kCount)
        return fail(Code::RuleOutcomeNotAllowed, where);
    const bool meets_2xx = meets(r, 200, 299);
    switch (r.outcome) {
    case RuleOutcome::Delivered:
        if (!within(r, 200, 299))
            return fail(Code::RuleOutcomeNotAllowed, where);
        break;
    case RuleOutcome::Rejected:
        // The root pointer ("") with no literal matches every JSON body, so it justifies nothing.
        // So does a condition that only says what the value is not, or how many there are.
        if (meets_2xx && std::ranges::none_of(r.when, pins_a_value) &&
            (!r.pointer.has_value() || (r.pointer->text.empty() && !r.literal.has_value())))
            return fail(Code::RejectedOn2xxNeedsPointer, where);
        break;
    case RuleOutcome::AuthFailed:
    case RuleOutcome::Throttled:
        if (meets_2xx)
            return fail(Code::RuleOutcomeNotAllowed, where);
        break;
    case RuleOutcome::Ambiguous:
        // A success status alone is never unclear; what the body says under it can be.
        if (!mutation || (meets_2xx && r.when.empty()))
            return fail(Code::RuleOutcomeNotAllowed, where);
        break;
    case RuleOutcome::EffectAssumed:
        if (!mutation)
            return fail(Code::RuleOutcomeNotAllowed, where);
        break;
    case RuleOutcome::JobStarted:
        // Only a job's start answer: 200 to 202 of a mutation that declares a job.
        if (!mutation || !has_job || !within(r, 200, 202))
            return fail(Code::RuleOutcomeNotAllowed, where);
        break;
    case RuleOutcome::kCount:
        return fail(Code::Unimplemented, where);
    }
    if (!mutation)
        return std::nullopt;
    // On a mutation, 3xx and every 1xx, 4xx and 5xx status outside the allow-list are never read as
    // "it did not happen".
    const bool maybe_effect =
        r.outcome == RuleOutcome::Ambiguous || r.outcome == RuleOutcome::EffectAssumed;
    if (meets(r, 300, 399) && !maybe_effect)
        return fail(Code::RuleOnRedirect, where);
    if (meets_ambiguous_only(r.status_lo, r.status_hi) && r.outcome != RuleOutcome::Ambiguous)
        return fail(Code::RuleOnAmbiguousOnlyStatus, where);
    if (r.outcome == RuleOutcome::EffectAssumed && !within(r, 300, 399))
        return fail(Code::EffectAssumedRange, where);
    return std::nullopt;
}

Check check_rules(const RequestDefinition& d) {
    if (d.rules.size() > kMaxRulesPerDefinition)
        return fail(Code::TooManyRules, "rules");
    for (std::size_t i = 0; i < d.rules.size(); ++i) {
        if (auto f = check_rule(d.rules[i], d.effect == Effect::Mutation, d.job.has_value(),
                                std::format("rules[{}]", i)))
            return f;
    }
    if (d.not_processed.empty())
        return std::nullopt;
    if (d.effect != Effect::Mutation)
        return fail(Code::NotProcessedNotAllowed, "not_processed");
    if (d.not_processed.size() > kMaxNotProcessed)
        return fail(Code::TooManyNotProcessed, "not_processed");
    for (std::size_t i = 0; i < d.not_processed.size(); ++i) {
        const auto s = d.not_processed[i];
        const auto first = d.not_processed.begin();
        const bool repeat = std::find(first, first + static_cast<std::ptrdiff_t>(i), s) !=
                            first + static_cast<std::ptrdiff_t>(i);
        // 401 and 429 are read as auth_failed and throttled by the status table; listing one here
        // would override that.
        if (s < 400 || s > 599 || s == 401 || s == 429 || repeat || meets_ambiguous_only(s, s))
            return fail(Code::NotProcessedNotAllowed, std::format("not_processed[{}]", i));
    }
    return std::nullopt;
}

/// Response headers an extraction may not read: each names a credential, a session or an
/// authentication challenge, and an extracted value is kept.
constexpr std::string_view kCredentialResponseHeaders[] = {
    "set-cookie",       "set-cookie2",        "cookie", "authorization", "proxy-authorization",
    "www-authenticate", "proxy-authenticate",
};

bool is_credential_response_header(std::string_view name) noexcept {
    return std::ranges::any_of(kCredentialResponseHeaders, [&](std::string_view banned) {
        return detail::ascii_iequals(name, banned);
    });
}

Check check_extraction(const Ctx& ctx) {
    const auto& d = ctx.def;
    if (d.extraction.empty())
        return std::nullopt;
    if (d.effect != Effect::Mutation || d.extraction.size() > kMaxExtractionsPerDefinition)
        return fail(Code::ExtractionFault, "extraction");
    std::set<std::string_view> names;
    std::size_t references = 0;
    for (std::size_t i = 0; i < d.extraction.size(); ++i) {
        const auto& e = d.extraction[i];
        const auto where = std::format("extraction[{}]", i);
        if (!is_identifier(e.name) || !names.insert(e.name).second || ctx.vars.contains(e.name))
            return fail(Code::ExtractionFault, where + ".name");
        references += e.is_reference ? 1 : 0;
        if (e.source >= ExtractionSource::kCount)
            return fail(Code::ExtractionFault, where + ".source");
        switch (e.source) {
        case ExtractionSource::JsonPointer:
            // The empty root pointer would read the whole body.
            if (!e.pointer.has_value() || !pointer_ok(*e.pointer) || e.pointer->text.empty() ||
                !e.header.empty() || e.first.has_value())
                return fail(Code::ExtractionFault, where);
            break;
        case ExtractionSource::FirstElement:
            if (!e.pointer.has_value() || !pointer_ok(*e.pointer) || e.pointer->text.empty() ||
                !e.header.empty() || !e.first.has_value() || !element_match_ok(*e.first))
                return fail(Code::ExtractionFault, where);
            break;
        case ExtractionSource::ResponseHeader:
            if (e.pointer.has_value() || e.first.has_value() || !is_token(e.header) ||
                is_credential_response_header(e.header))
                return fail(Code::ExtractionFault, where);
            break;
        case ExtractionSource::kCount:
            return fail(Code::ExtractionFault, where + ".source");
        }
    }
    return references > 1 ? fail(Code::ExtractionFault, "extraction") : std::nullopt;
}

// --- probe match -----------------------------------------------------------------------------

/// A probe read's match declaration: the array pointer may be the root, the key and reference
/// pointers may not (an element holding the key at its own root has no field to read).
Check check_matches(const Ctx& ctx) {
    const auto& m = ctx.def.matches;
    if (!m.has_value())
        return std::nullopt;
    if (!pointer_ok(m->result_pointer))
        return fail(Code::ProbeMatchFault, "matches.result_pointer");
    if (!pointer_ok(m->key_pointer) || m->key_pointer.text.empty())
        return fail(Code::ProbeMatchFault, "matches.key_pointer");
    if (m->reference_pointer.has_value() &&
        (!pointer_ok(*m->reference_pointer) || m->reference_pointer->text.empty()))
        return fail(Code::ProbeMatchFault, "matches.reference_pointer");
    return std::nullopt;
}

// --- guarantee -------------------------------------------------------------------------------

/// The carrier of a receiver-dedup key: the dispatch over KeyCarrier. `facts` says where the
/// body template put wire keys.
Check check_carrier(const Ctx& ctx, const ReceiverDedupDecl& a, const BodyFacts& facts) {
    constexpr auto kWhere = "guarantee.carrier";
    switch (a.carrier) {
    case KeyCarrier::Header: {
        if (a.body_pointer.has_value() || !is_token(a.header))
            return fail(Code::CarrierFault, kWhere);
        if (!is_request_header_name(a.header))
            return fail(Code::BadHeaderName, kWhere);
        if (header_reserved(a.header))
            return fail(Code::ReservedHeader, kWhere);
        for (const auto& h : ctx.def.headers) {
            if (detail::ascii_iequals(h.name, a.header))
                return fail(Code::DuplicateHeader, kWhere);
        }
        return std::nullopt; // a wire key in the body was already refused by the body walk
    }
    case KeyCarrier::BodyPointer:
        if (!a.header.empty() || !a.body_pointer.has_value() || !pointer_ok(*a.body_pointer))
            return fail(Code::CarrierFault, kWhere);
        if (facts.wire_keys != 1 || !(*facts.first_wire_key == a.body_pointer->ptr))
            return fail(Code::KeyPointerFault, "guarantee.body_pointer");
        return std::nullopt;
    case KeyCarrier::kCount:
        break;
    }
    return fail(Code::Unimplemented, kWhere);
}

Check check_receiver_dedup(const Ctx& ctx, const ReceiverDedupDecl& a, const BodyFacts& facts) {
    if (a.carrier >= KeyCarrier::kCount || a.scope >= DedupScope::kCount ||
        a.same_key_diff >= SameKeyDifferentPayload::kCount)
        return fail(Code::CarrierFault, "guarantee");
    if (a.window < kMinDedupWindow || a.window > kMaxDedupWindow)
        return fail(Code::BoundOutOfRange, "guarantee.window_seconds");
    return check_carrier(ctx, a, facts);
}

/// Class ProbeReconcile: the key is in the body once at the declared pointer, the wait is within
/// bounds, and the probe is named by a valid id (that the set holds such a read is checked by
/// validate_definitions).
Check check_probe_reconcile(const ProbeReconcileDecl& a, const BodyFacts& facts) {
    if (a.on_absent >= OnAbsent::kCount)
        return fail(Code::BoundOutOfRange, "guarantee.on_absent");
    if (a.settle_delay < kMinProbeSettleDelay || a.settle_delay > kMaxProbeSettleDelay)
        return fail(Code::BoundOutOfRange, "guarantee.settle_delay_seconds");
    if (!pointer_ok(a.body_pointer))
        return fail(Code::CarrierFault, "guarantee.body_pointer");
    if (facts.wire_keys != 1 || !(*facts.first_wire_key == a.body_pointer.ptr))
        return fail(Code::KeyPointerFault, "guarantee.body_pointer");
    if (!is_identifier(a.probe))
        return fail(Code::ProbeReferenceFault, "guarantee.probe");
    return std::nullopt;
}

/// The dispatch over GuaranteeClass.
Check check_guarantee(const Ctx& ctx, const BodyFacts& facts) {
    if (!ctx.def.guarantee.has_value())
        return std::nullopt;
    switch (guarantee_class(*ctx.def.guarantee)) {
    case GuaranteeClass::ReceiverDedup:
        return check_receiver_dedup(ctx, std::get<ReceiverDedupDecl>(*ctx.def.guarantee), facts);
    case GuaranteeClass::None:
        return std::nullopt;
    case GuaranteeClass::ProbeReconcile:
        return check_probe_reconcile(std::get<ProbeReconcileDecl>(*ctx.def.guarantee), facts);
    case GuaranteeClass::kCount:
        break;
    }
    return fail(Code::Unimplemented, "guarantee");
}

// --- job -------------------------------------------------------------------------------------

/// One condition set of a job: at least `least` and at most kMaxConditionsPerRule conditions, each
/// one the registry allows.
Check check_job_set(const std::vector<Condition>& set, std::size_t least,
                    const std::string& where) {
    if (set.size() < least || set.size() > kMaxConditionsPerRule)
        return fail(Code::ConditionFault, where);
    for (std::size_t i = 0; i < set.size(); ++i) {
        if (!condition_ok(set[i]))
            return fail(Code::ConditionFault, std::format("{}[{}]", where, i));
    }
    return std::nullopt;
}

/// In a definition with a job, a `delivered` rule whose statuses meet those of a `job_started` rule
/// and a `rejected` rule whose statuses meet 200 to 299 must each pin a value the vendor sent: with
/// none, the rule could read a started job as done, or as refused, and a refused request may be
/// sent again, which starts a second job. The order of the rules does not matter.
Check check_job_rules_pin_values(const RequestDefinition& d) {
    for (std::size_t i = 0; i < d.rules.size(); ++i) {
        const auto& r = d.rules[i];
        bool reads_a_start = false;
        if (r.outcome == RuleOutcome::Delivered) {
            reads_a_start = std::ranges::any_of(d.rules, [&](const OutcomeRule& s) {
                return s.outcome == RuleOutcome::JobStarted && meets(r, s.status_lo, s.status_hi);
            });
        } else if (r.outcome == RuleOutcome::Rejected) {
            reads_a_start = meets(r, 200, 299);
        }
        if (reads_a_start && !rule_pins_a_sent_value(r))
            return fail(Code::RuleOutcomeNotAllowed, std::format("rules[{}]", i));
    }
    return std::nullopt;
}

/// The `job` block of one definition. That its `poll` names a poll read of the set is checked by
/// validate_definitions.
Check check_job(const RequestDefinition& d) {
    if (!d.job.has_value())
        return std::nullopt;
    const auto& j = *d.job;
    // Only a mutation of class None or ReceiverDedup carries a job.
    if (d.effect != Effect::Mutation || d.repeat_safe || !d.guarantee.has_value() ||
        std::holds_alternative<ProbeReconcileDecl>(*d.guarantee))
        return fail(Code::JobFault, "job");
    if (!pointer_ok(j.reference) || j.reference.text.empty())
        return fail(Code::JobFault, "job.reference");
    if (!is_identifier(j.poll))
        return fail(Code::JobFault, "job.poll");
    if (j.interval < kMinJobInterval || j.interval > kMaxJobInterval)
        return fail(Code::BoundOutOfRange, "job.interval_seconds");
    if (j.max_wait < kMinJobMaxWait || j.max_wait > kMaxJobMaxWait)
        return fail(Code::BoundOutOfRange, "job.max_wait_seconds");
    if (j.interval > j.max_wait)
        return fail(Code::BoundOutOfRange, "job.interval_seconds");
    if (auto f = check_job_set(j.succeeded, 1, "job.succeeded"))
        return f;
    if (auto f = check_job_set(j.failed, 1, "job.failed"))
        return f;
    if (auto f = check_job_set(j.running, 1, "job.running"))
        return f;
    if (auto f = check_job_set(j.partial, 0, "job.partial"))
        return f;
    if (std::ranges::none_of(
            d.rules, [](const OutcomeRule& r) { return r.outcome == RuleOutcome::JobStarted; }))
        return fail(Code::JobFault, "rules");
    return check_job_rules_pin_values(d);
}

/// How many lists the conditions of `set` read.
std::size_t lists_read(const std::vector<Condition>& set) {
    return static_cast<std::size_t>(
        std::ranges::count_if(set, [](const Condition& c) { return c.count.has_value(); }));
}

Check check_all(const RequestDefinition& d) {
    if (auto f = check_shape(d))
        return f;
    auto vars = check_variables(d);
    if (!vars)
        return vars.error();
    const Ctx ctx{d, std::move(*vars)};
    if (auto f = check_path(ctx))
        return f;
    if (auto f = check_query(ctx))
        return f;
    if (auto f = check_headers(ctx))
        return f;
    if (auto f = check_job_ref_count(d))
        return f;
    const auto facts = check_body(ctx);
    if (!facts)
        return facts.error();
    if (auto f = check_variables_used(ctx))
        return f;
    if (auto f = check_rules(d))
        return f;
    if (auto f = check_extraction(ctx))
        return f;
    if (auto f = check_list_reads(d))
        return f;
    if (auto f = check_matches(ctx))
        return f;
    if (auto f = check_guarantee(ctx, *facts))
        return f;
    return check_job(d);
}

} // namespace

bool is_identifier(std::string_view s) noexcept {
    if (s.empty() || s.size() > 64 || s.front() < 'a' || s.front() > 'z')
        return false;
    return std::ranges::all_of(
        s, [](char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'; });
}

bool is_job_poll(const RequestDefinition& def) noexcept {
    const auto is_ref = [](const TemplatePart& part) {
        return std::holds_alternative<JobRef>(part);
    };
    return std::ranges::any_of(def.path_segments, is_ref) ||
           std::ranges::any_of(def.query, [&](const QueryParam& q) { return is_ref(q.value); });
}

bool is_request_header_name(std::string_view name) noexcept {
    return is_token(name) && std::ranges::all_of(name, [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-';
           });
}

bool connection_header_allowed(std::string_view name) noexcept {
    return is_request_header_name(name) &&
           (!header_reserved(name) || detail::ascii_iequals(name, "X-Api-Key"));
}

std::expected<PackPointer, DefinitionFaultCode> parse_pack_pointer(std::string_view text) {
    if (text.size() > kMaxConstantBytes || !is_clean_text(text))
        return std::unexpected(Code::BadPointer);
    try {
        return PackPointer{std::string{text}, Json::json_pointer{std::string{text}}};
    } catch (const Json::exception&) {
        return std::unexpected(Code::BadPointer);
    }
}

std::optional<DefinitionFault> validate_definition(const RequestDefinition& def) {
    const auto fault = check_all(def);
    if (!fault)
        return std::nullopt;
    return DefinitionFault{is_identifier(def.id) ? def.id : std::string{}, fault->code,
                           fault->where};
}

std::optional<DefinitionFault> validate_definitions(std::span<const RequestDefinition> defs) {
    if (defs.size() > kMaxDefinitionsPerPack)
        return DefinitionFault{std::string{}, Code::TooManyEntries, "definitions"};
    std::set<std::string_view> ids;
    for (std::size_t i = 0; i < defs.size(); ++i) {
        if (auto fault = validate_definition(defs[i])) {
            fault->index = i;
            return fault;
        }
        if (!ids.insert(defs[i].id).second)
            return DefinitionFault{defs[i].id, Code::DuplicateId,
                                   std::format("definitions[{}].id", i), i};
    }
    // Every member is valid on its own, so a class ProbeReconcile `probe` and a job's `poll` are
    // valid ids: a `probe` must name a member that is a read with `matches`, and a `poll` a member
    // that holds a job reference.
    std::set<std::string_view> probes;
    std::unordered_map<std::string_view, const RequestDefinition*> polls;
    for (const auto& d : defs) {
        if (d.matches.has_value())
            probes.insert(d.id);
        if (is_job_poll(d))
            polls.emplace(d.id, &d);
    }
    for (std::size_t i = 0; i < defs.size(); ++i) {
        const auto& d = defs[i];
        if (d.guarantee.has_value()) {
            const auto* decl = std::get_if<ProbeReconcileDecl>(&*d.guarantee);
            if (decl != nullptr && !probes.contains(decl->probe))
                return DefinitionFault{d.id, Code::ProbeReferenceFault, "guarantee.probe", i};
        }
        if (!d.job.has_value())
            continue;
        const auto poll = polls.find(d.job->poll);
        if (poll == polls.end())
            return DefinitionFault{d.id, Code::JobFault, "job.poll", i};
        // One poll answer is read by the poll's own rules and by the four sets, so their lists
        // count together.
        std::size_t lists = lists_read(d.job->succeeded) + lists_read(d.job->failed) +
                            lists_read(d.job->running) + lists_read(d.job->partial);
        for (const auto& r : poll->second->rules)
            lists += lists_read(r.when);
        if (lists > kMaxConditionListsPerDefinition)
            return DefinitionFault{d.id, Code::ConditionFault, "job", i};
    }
    return std::nullopt;
}

} // namespace yuzu::server::outbound
