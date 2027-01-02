/// @file outbound_render.cpp
/// The request renderer (PR 1.1c-1). See outbound_render.hpp for what it builds and the order in
/// which faults are found.

#include "outbound_render.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <optional>
#include <system_error>
#include <unordered_map>

#include <yuzu/log_token.hpp> // utf8_sequence_length: the one UTF-8 rule

#include "outbound_encoders.hpp"

namespace yuzu::server::outbound {

namespace {

using Fault = RenderFault;
using Json = nlohmann::json;

static_assert(std::variant_size_v<TemplatePart> == 5,
              "each place that reads a template part refuses a kind it does not accept: "
              "review them when a kind is added");
using Check = std::optional<Fault>;
template <class T> using Result = std::expected<T, Fault>;

/// The variables of a definition by name.
using VarTable = std::unordered_map<std::string_view, const VariableSpec*>;

/// Well-formed UTF-8 with no NUL: the text a JSON string literal may hold here.
bool is_json_text(std::string_view s) noexcept {
    for (std::size_t i = 0; i < s.size();) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c == 0)
            return false;
        if (c < 0x80) {
            ++i;
            continue;
        }
        const std::size_t len = ::yuzu::utf8_sequence_length(s, i);
        if (len == 0)
            return false;
        i += len;
    }
    return true;
}

/// A canonical decimal int64 ("0" or "-?[1-9][0-9]*"), nothing else.
std::optional<std::int64_t> parse_canonical_integer(std::string_view s) noexcept {
    if (s.empty())
        return std::nullopt;
    const std::size_t first = s.front() == '-' ? 1 : 0;
    if (first >= s.size() || s[first] < '0' || s[first] > '9')
        return std::nullopt;
    if (s[first] == '0' && (first == 1 || s.size() > 1))
        return std::nullopt; // "-0", "00", "01"
    for (std::size_t i = first; i < s.size(); ++i) {
        if (s[i] < '0' || s[i] > '9')
            return std::nullopt;
    }
    std::int64_t v = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || end != s.data() + s.size())
        return std::nullopt;
    return v;
}

/// The check of one value against its variable: the dispatch over VariableType.
Check check_value(const VariableSpec& spec, std::string_view text) noexcept {
    switch (spec.type) {
    case VariableType::String:
        return (text.size() <= std::min(spec.max_len, kMaxStringVariableBytes) &&
                is_json_text(text))
                   ? std::nullopt
                   : Check{Fault::BadValue};
    case VariableType::Integer: {
        const auto v = parse_canonical_integer(text);
        return (v && *v >= spec.min && *v <= spec.max) ? std::nullopt : Check{Fault::BadValue};
    }
    case VariableType::Boolean:
        return (text == "true" || text == "false") ? std::nullopt : Check{Fault::BadValue};
    case VariableType::kCount:
        break;
    }
    return Fault::Unimplemented;
}

/// Phase 1. Every declared variable has a value that passes its check; no value is left over.
Result<VarTable> check_variables(const RequestDefinition& def, const VariableValues& values) {
    VarTable table;
    for (const auto& spec : def.variables) {
        if (spec.type >= VariableType::kCount || !table.emplace(spec.name, &spec).second)
            return std::unexpected(Fault::BadDefinition);
        const auto it = values.find(spec.name);
        if (it == values.end())
            return std::unexpected(Fault::MissingVariable);
        if (const auto f = check_value(spec, it->second))
            return std::unexpected(*f);
    }
    for (const auto& kv : values) {
        if (!table.contains(kv.first))
            return std::unexpected(Fault::UnknownVariable);
    }
    return table;
}

/// What the definition says about the wire key. A definition is keyed when it is a class A or a
/// class C mutation, or a read with `matches`. Only class A has `decl`: every use of it checks it
/// for null first.
struct KeyUse {
    bool keyed = false; ///< needs a valid key
    bool in_body =
        false; ///< the key is carried in the body: a path segment and `$wire_key` allowed
    bool in_query = false; ///< a read with `matches`: a key filter allowed in a query value
    const ReceiverDedupDecl* decl = nullptr; ///< class A only
};

KeyUse key_use(const RequestDefinition& def) noexcept {
    KeyUse k;
    if (def.guarantee.has_value()) {
        k.decl = std::get_if<ReceiverDedupDecl>(&*def.guarantee);
        const bool probe = std::holds_alternative<ProbeReconcileDecl>(*def.guarantee);
        k.keyed = k.decl != nullptr || probe;
        k.in_body = probe || (k.decl != nullptr && k.decl->carrier == KeyCarrier::BodyPointer);
    }
    if (def.matches.has_value() && def.effect == Effect::Read && def.method == HttpMethod::Get) {
        k.keyed = true;
        k.in_query = true;
    }
    return k;
}

/// The carrier header name when the key is carried in a header, else empty.
std::string_view carrier_header(const KeyUse& k) noexcept {
    return (k.decl != nullptr && k.decl->carrier == KeyCarrier::Header)
               ? std::string_view{k.decl->header}
               : std::string_view{};
}

/// What a template part may name, for one render.
struct Env {
    const VarTable& vars;
    const VariableValues& values;
    std::string_view wire_key;
    bool wire_key_in_body;
    bool key_filter_allowed;
    std::string_view request_id;
    std::string_view job_ref;
};

/// The text of a variable the template names; nullptr when the definition does not declare it.
const std::string* variable_text(const Env& env, const std::string& name) {
    const auto spec = env.vars.find(name);
    if (spec == env.vars.end())
        return nullptr;
    return &env.values.find(name)->second; // phase 1 saw a value for every declared variable
}

/// Phase 3. The auth check; never applies a credential. An ApiKeyHeader name follows
/// connection_header_allowed: the request header name rule (ASCII letters, digits and `-` only),
/// and not reserved except X-Api-Key. So a receiver that folds another byte to `-` cannot reach a
/// reserved or a definition header through it.
Check check_auth(const RequestDefinition& def, const AuthInjection& auth, const KeyUse& key) {
    switch (auth.scheme) {
    case AuthScheme::None:
    case AuthScheme::Basic:
    case AuthScheme::BearerStatic:
    case AuthScheme::OAuth2ClientCredentials:
        return auth.header_name.empty() ? std::nullopt : Check{Fault::BadAuthHeader};
    case AuthScheme::ApiKeyHeader: {
        if (!connection_header_allowed(auth.header_name))
            return Fault::BadAuthHeader;
        for (const auto& h : def.headers) {
            if (detail::ascii_iequals(h.name, auth.header_name))
                return Fault::AuthHeaderClash;
        }
        const auto carrier = carrier_header(key);
        if (!carrier.empty() && detail::ascii_iequals(carrier, auth.header_name))
            return Fault::AuthHeaderClash;
        return std::nullopt;
    }
    case AuthScheme::kCount:
        break;
    }
    return Fault::Unimplemented;
}

// --- path, query, headers --------------------------------------------------------------------

/// Phase 4. The path: each segment encoded, then joined under the prefix.
Result<std::string> render_path(const RequestDefinition& def, const Env& env,
                                std::string_view prefix) {
    if (def.method >= HttpMethod::kCount || def.path_segments.size() > kMaxTemplateEntries)
        return std::unexpected(Fault::BadDefinition);
    std::vector<std::string> segments;
    segments.reserve(def.path_segments.size());
    for (const auto& part : def.path_segments) {
        if (const auto* c = std::get_if<Constant>(&part)) {
            // The join accepts "..." and "a..b"; a pack constant holding ".." is refused here.
            if (c->text == "." || c->text.find("..") != std::string::npos)
                return std::unexpected(Fault::Path);
            segments.push_back(c->text);
        } else if (const auto* v = std::get_if<VariableRef>(&part)) {
            const auto* text = variable_text(env, v->name);
            if (text == nullptr)
                return std::unexpected(Fault::BadDefinition);
            auto enc = encode_for(EncoderPosition::PathSegment, *text);
            if (!enc)
                return std::unexpected(enc.error());
            segments.push_back(std::move(*enc));
        } else if (std::holds_alternative<WireKeyRef>(part)) {
            if (!env.wire_key_in_body)
                return std::unexpected(Fault::BadDefinition);
            auto enc = encode_for(EncoderPosition::PathSegment, env.wire_key);
            if (!enc)
                return std::unexpected(enc.error());
            segments.push_back(std::move(*enc));
        } else if (std::holds_alternative<JobRef>(part)) {
            if (!is_job_reference(env.job_ref))
                return std::unexpected(Fault::BadServerValue);
            auto enc = encode_for(EncoderPosition::PathSegment, env.job_ref);
            if (!enc)
                return std::unexpected(enc.error());
            segments.push_back(std::move(*enc));
        } else {
            return std::unexpected(Fault::BadDefinition); // a key filter is a query value only
        }
    }
    auto path = join_and_canonicalise(prefix, segments);
    if (!path)
        return std::unexpected(Fault::Path);
    return std::move(*path);
}

/// Phase 5. The query string, with its "?" when there is at least one parameter.
Result<std::string> render_query(const RequestDefinition& def, const Env& env) {
    if (def.query.size() > kMaxTemplateEntries)
        return std::unexpected(Fault::BadDefinition);
    std::string out;
    for (const auto& p : def.query) {
        if (!check_query_name(p.name))
            return std::unexpected(Fault::BadDefinition);
        std::string_view text;
        std::string filter; // owns the text of a key filter
        if (const auto* c = std::get_if<Constant>(&p.value)) {
            text = c->text;
        } else if (const auto* v = std::get_if<VariableRef>(&p.value)) {
            const auto* t = variable_text(env, v->name);
            if (t == nullptr)
                return std::unexpected(Fault::BadDefinition);
            text = *t;
        } else if (const auto* kf = std::get_if<KeyFilter>(&p.value)) {
            if (!env.key_filter_allowed)
                return std::unexpected(Fault::BadDefinition);
            auto built = build_equality_filter(kf->field, env.wire_key);
            if (!built) {
                return std::unexpected(built.error() == EncodeFault::InvalidWireKey
                                           ? Fault::BadWireKey
                                           : Fault::BadDefinition);
            }
            filter = std::move(*built);
            text = filter;
        } else if (std::holds_alternative<JobRef>(p.value)) {
            if (!is_job_reference(env.job_ref))
                return std::unexpected(Fault::BadServerValue);
            text = env.job_ref;
        } else {
            return std::unexpected(Fault::BadDefinition); // a wire key is never a query value
        }
        const auto enc = encode_for(EncoderPosition::QueryValue, text);
        if (!enc)
            return std::unexpected(enc.error());
        out.push_back(out.empty() ? '?' : '&');
        out += p.name;
        out.push_back('=');
        out += *enc;
    }
    return out;
}

/// Phase 6, one header. The value is the parts joined; the whole is checked.
Result<std::string> render_header_value(const HeaderTemplate& h, const Env& env) {
    std::string value;
    for (const auto& part : h.value) {
        if (const auto* c = std::get_if<Constant>(&part)) {
            value += c->text;
        } else if (const auto* v = std::get_if<VariableRef>(&part)) {
            const auto* t = variable_text(env, v->name);
            if (t == nullptr)
                return std::unexpected(Fault::BadDefinition);
            if (!encode_for(EncoderPosition::HeaderValue, *t))
                return std::unexpected(Fault::HeaderValue);
            value += *t;
        } else {
            return std::unexpected(Fault::BadDefinition); // no wire key, no key filter here
        }
        if (value.size() > kMaxHeaderValueBytes)
            return std::unexpected(Fault::HeaderValue);
    }
    if (!check_header_value(value))
        return std::unexpected(Fault::HeaderValue);
    return value;
}

/// Phase 6. The definition's headers in order, then the carrier header.
Result<HeaderList> render_headers(const RequestDefinition& def, const Env& env, const KeyUse& key) {
    if (def.headers.size() > kMaxTemplateEntries)
        return std::unexpected(Fault::BadDefinition);
    HeaderList out;
    out.reserve(def.headers.size() + 1);
    for (const auto& h : def.headers) {
        if (!is_request_header_name(h.name) || header_reserved(h.name))
            return std::unexpected(Fault::BadDefinition);
        auto value = render_header_value(h, env);
        if (!value)
            return std::unexpected(value.error());
        out.emplace_back(h.name, std::move(*value));
    }
    const auto carrier = carrier_header(key);
    if (key.decl != nullptr && key.decl->carrier == KeyCarrier::Header) {
        if (!is_request_header_name(carrier) || header_reserved(carrier))
            return std::unexpected(Fault::BadDefinition);
        for (const auto& h : def.headers) {
            if (detail::ascii_iequals(h.name, carrier))
                return std::unexpected(Fault::BadDefinition);
        }
        out.emplace_back(std::string{carrier}, std::string{env.wire_key});
    }
    return out;
}

// --- body ------------------------------------------------------------------------------------

/// Writes the rendered body straight into a string, keeping a running size and stopping with
/// BodyTooLarge as soon as a token takes it past kMaxRequestBodyBytes. One escaped string literal
/// can be built before that check, up to six times the text it escapes.
class BodyWriter {
public:
    explicit BodyWriter(const Env& env) : env_(env) {}

    Check walk(const Json& j, std::size_t depth);
    std::string take() { return std::move(out_); }

private:
    Check put(std::string_view s) {
        out_.append(s);
        return out_.size() > kMaxRequestBodyBytes ? Check{Fault::BodyTooLarge} : std::nullopt;
    }
    /// A string leaf: `from_template` text is the pack's (a bad one is a bad definition),
    /// otherwise it is a variable's or the wire key (a refusal is an encode fault).
    Check put_string(std::string_view text, bool from_template);
    Check placeholder(const Json& j);

    const Env& env_;
    std::string out_;
    std::size_t values_ = 0;
};

Check BodyWriter::put_string(std::string_view text, bool from_template) {
    // A string literal is at least its text and two quotes: stop before escaping a huge one.
    if (out_.size() + text.size() + 2 > kMaxRequestBodyBytes)
        return Fault::BodyTooLarge;
    const auto lit = encode_for(EncoderPosition::JsonValue, text);
    if (!lit)
        return from_template ? Fault::BadDefinition : lit.error();
    return put(*lit);
}

/// An object whose keys start with "$" stands for a whole leaf.
Check BodyWriter::placeholder(const Json& j) {
    if (j.size() != 1)
        return Fault::BadDefinition;
    const auto it = j.begin();
    if (it.key() == "$var") {
        if (!it->is_string())
            return Fault::BadDefinition;
        const auto& name = it->get_ref<const std::string&>();
        const auto spec = env_.vars.find(name);
        if (spec == env_.vars.end())
            return Fault::BadDefinition;
        const std::string& text = env_.values.find(name)->second;
        switch (spec->second->type) {
        case VariableType::String:
            return put_string(text, false);
        case VariableType::Integer:
        case VariableType::Boolean:
            return put(text); // canonical text, checked in phase 1
        case VariableType::kCount:
            break;
        }
        return Fault::Unimplemented;
    }
    if (it.key() == "$wire_key") {
        if (!it->is_boolean() || !it->get<bool>() || !env_.wire_key_in_body)
            return Fault::BadDefinition;
        return put_string(env_.wire_key, false);
    }
    if (it.key() == "$request_id") {
        if (!it->is_boolean() || !it->get<bool>())
            return Fault::BadDefinition;
        if (!is_wire_key(env_.request_id))
            return Fault::BadServerValue;
        return put_string(env_.request_id, false);
    }
    return Fault::BadDefinition;
}

Check BodyWriter::walk(const Json& j, std::size_t depth) {
    if (++values_ > kMaxJsonValues)
        return Fault::BadDefinition;
    if (j.is_string())
        return put_string(j.get_ref<const std::string&>(), true);
    if (j.is_null() || j.is_boolean() || j.is_number_integer() || j.is_number_unsigned())
        return put(j.dump());
    if (j.is_number_float())
        return std::isfinite(j.get<double>()) ? put(j.dump()) : Check{Fault::BadDefinition};
    if (depth + 1 > static_cast<std::size_t>(kMaxJsonDepth) || (!j.is_array() && !j.is_object()))
        return Fault::BadDefinition;
    if (j.is_array()) {
        if (auto f = put("["))
            return f;
        for (std::size_t i = 0; i < j.size(); ++i) {
            if (i > 0) {
                if (auto f = put(","))
                    return f;
            }
            if (auto f = walk(j[i], depth + 1))
                return f;
        }
        return put("]");
    }
    const bool dollar = std::ranges::any_of(
        j.items(), [](const auto& kv) { return !kv.key().empty() && kv.key().front() == '$'; });
    if (dollar)
        return placeholder(j);
    if (auto f = put("{"))
        return f;
    bool first = true;
    for (const auto& kv : j.items()) {
        if (!first) {
            if (auto f = put(","))
                return f;
        }
        first = false;
        if (auto f = put_string(kv.key(), true))
            return f;
        if (auto f = put(":"))
            return f;
        if (auto f = walk(kv.value(), depth + 1))
            return f;
    }
    return put("}");
}

/// Phase 7. The body, when the definition has a template.
Result<std::string> render_body(const RequestDefinition& def, const Env& env) {
    if (!def.body_template.has_value())
        return std::string{};
    if (def.method != HttpMethod::Post && def.method != HttpMethod::Put &&
        def.method != HttpMethod::Patch)
        return std::unexpected(Fault::BadDefinition);
    BodyWriter writer{env};
    if (const auto f = writer.walk(*def.body_template, 0))
        return std::unexpected(*f);
    return writer.take();
}

/// Appends `n` as four big-endian bytes.
void put_u32be(std::string& out, std::size_t n) {
    const auto v = static_cast<std::uint32_t>(n);
    out.push_back(static_cast<char>((v >> 24) & 0xFF));
    out.push_back(static_cast<char>((v >> 16) & 0xFF));
    out.push_back(static_cast<char>((v >> 8) & 0xFF));
    out.push_back(static_cast<char>(v & 0xFF));
}

void put_field(std::string& out, std::string_view bytes) {
    put_u32be(out, bytes.size());
    out.append(bytes);
}

} // namespace

std::expected<std::string, RenderFault> encode_for(EncoderPosition position,
                                                   std::string_view text) {
    switch (position) {
    case EncoderPosition::PathSegment: {
        auto r = encode_path_segment(text);
        if (!r)
            return std::unexpected(Fault::Encode);
        return std::move(*r);
    }
    case EncoderPosition::QueryValue: {
        auto r = encode_query_value(text);
        if (!r)
            return std::unexpected(Fault::Encode);
        return std::move(*r);
    }
    case EncoderPosition::HeaderValue:
        // Control bytes and every byte of 0x80 or above; the edge-space rule is the whole
        // value's, so it is not checked on a part.
        if (url_has_control_bytes(text) ||
            std::ranges::any_of(text, [](char c) { return static_cast<unsigned char>(c) >= 0x80; }))
            return std::unexpected(Fault::Encode);
        return std::string{text};
    case EncoderPosition::JsonValue:
        if (!is_json_text(text))
            return std::unexpected(Fault::Encode);
        try {
            return Json(std::string{text}).dump();
        } catch (const Json::exception&) {
            return std::unexpected(Fault::Encode);
        }
    case EncoderPosition::kCount:
        break;
    }
    return std::unexpected(Fault::Unimplemented);
}

std::expected<RenderedRequest, RenderFault> render(const RequestDefinition& def,
                                                   const RenderInput& in) {
    auto vars = check_variables(def, in.variables);
    if (!vars)
        return std::unexpected(vars.error());
    const KeyUse key = key_use(def);
    if (key.keyed && !is_wire_key(in.wire_key))
        return std::unexpected(Fault::BadWireKey);
    if (const auto f = check_auth(def, in.auth, key))
        return std::unexpected(*f);

    const Env env{*vars,        in.variables,  in.wire_key, key.in_body,
                  key.in_query, in.request_id, in.job_ref};
    RenderedRequest out;
    out.method = def.method;
    out.auth = in.auth;

    auto path = render_path(def, env, in.path_prefix);
    if (!path)
        return std::unexpected(path.error());
    auto query = render_query(def, env);
    if (!query)
        return std::unexpected(query.error());
    out.path_and_query = std::move(*path);
    out.path_and_query += *query;
    if (out.path_and_query.size() > kMaxPathAndQueryBytes)
        return std::unexpected(Fault::PathAndQueryTooLong);

    auto headers = render_headers(def, env, key);
    if (!headers)
        return std::unexpected(headers.error());
    out.headers = std::move(*headers);

    auto body = render_body(def, env);
    if (!body)
        return std::unexpected(body.error());
    out.body = std::move(*body);
    if (def.body_template.has_value())
        out.content_type = std::string{content_type_of(BodyEncoding::Json)};
    return out;
}

std::expected<std::string, RenderFault> canonical_variable_bytes(const RequestDefinition& def,
                                                                 const VariableValues& values) {
    const auto vars = check_variables(def, values);
    if (!vars)
        return std::unexpected(vars.error());
    std::string out;
    for (const auto& [name, text] : values) { // the map is in name order
        put_field(out, name);
        put_field(out, ::yuzu::server::outbound::name(vars->at(name)->type));
        put_field(out, text);
    }
    return out;
}

std::optional<VariableValues> decode_canonical_variables(std::string_view bytes) {
    VariableValues out;
    std::size_t pos = 0;
    const auto field = [&]() -> std::optional<std::string_view> {
        if (bytes.size() - pos < 4)
            return std::nullopt;
        std::size_t n = 0;
        for (std::size_t i = 0; i < 4; ++i)
            n = (n << 8) | static_cast<unsigned char>(bytes[pos + i]);
        pos += 4;
        if (bytes.size() - pos < n)
            return std::nullopt;
        const auto view = bytes.substr(pos, n);
        pos += n;
        return view;
    };
    std::string previous;
    bool first = true;
    while (pos < bytes.size()) {
        const auto name = field();
        const auto type = name ? field() : std::nullopt;
        const auto text = type ? field() : std::nullopt;
        if (!text)
            return std::nullopt;
        if (!first && !(previous < *name))
            return std::nullopt;
        previous = std::string{*name};
        first = false;
        out.emplace(std::string{*name}, std::string{*text});
    }
    return out;
}

} // namespace yuzu::server::outbound
