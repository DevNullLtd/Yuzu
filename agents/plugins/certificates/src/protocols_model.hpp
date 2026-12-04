#pragma once

// protocols_model.hpp -- the row model of the certificates plugin's protocol and binding report:
// what a device is CONFIGURED to speak (a `proto` row) and which certificate a service is
// CONFIGURED to present (a `binding` row). Header-only, portable, no I/O.
//
// A proto row is evidence scoped to its SOURCE, never a device-wide claim: a key a source does not
// set is one row with origin `default` and value `os_default` or `implementation_default`, never a
// guessed protocol list. Proto and binding rows of one server block share source_id and scope.
//
// Parsers hand rows to a RowSink one at a time and keep no row list; a sink that answers false stops
// the parser at once (`Emitter::emit` returns false and records `interrupted`). EVERY ROW FITS A
// SLICE: a value or reference over kMaxProtoValueBytes, or any other free-text field over
// kMaxProtoMetaBytes, is written `-` with its byte length in the `scope` detail and makes the source
// partial (reason value_over_bound), so kMaxProtoRowBytes bounds the largest row a source can emit.
//
// Secrets: a parser copies only the keys of its constexpr allow-list into a Setting; nothing else of a
// file reaches the model (see AllowList).

#include <row_field.hpp>
#include <wire_utf8.hpp>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace yuzu::certificates_protocols {

/// A setting value or a binding reference above this is `-` plus its length (value_over_bound).
inline constexpr std::size_t kMaxProtoValueBytes = 16 * 1024;
/// Every other free-text field (locator, scope, key, endpoint) is bounded here, same rule.
inline constexpr std::size_t kMaxProtoMetaBytes = 4 * 1024;
/// Worst-case bytes of one formatted proto or binding row: the larger free field, three meta fields,
/// every byte escaped to two, plus the fixed tokens, source id and the `<field>_bytes=N` detail.
inline constexpr std::size_t kMaxProtoRowBytes = 2 * (kMaxProtoValueBytes + 3 * kMaxProtoMetaBytes) + 512;

enum class Family { tls, ssh, ipsec };
enum class Role { client, server, both, unknown };
enum class Origin { explicit_, default_, unknown };
enum class RefKind { sha1, path, keychain_label, none };
enum class Resolve { resolved, not_found, unreadable, not_a_certificate, unsupported_ref, not_attempted };

[[nodiscard]] constexpr std::string_view token(Family f) {
    switch (f) {
    case Family::tls:
        return "tls";
    case Family::ssh:
        return "ssh";
    case Family::ipsec:
        return "ipsec";
    }
    return "tls";
}
[[nodiscard]] constexpr std::string_view token(Role r) {
    switch (r) {
    case Role::client:
        return "client";
    case Role::server:
        return "server";
    case Role::both:
        return "both";
    case Role::unknown:
        return "unknown";
    }
    return "unknown";
}
[[nodiscard]] constexpr std::string_view token(Origin o) {
    switch (o) {
    case Origin::explicit_:
        return "explicit";
    case Origin::default_:
        return "default";
    case Origin::unknown:
        return "unknown";
    }
    return "unknown";
}
[[nodiscard]] constexpr std::string_view token(RefKind k) {
    switch (k) {
    case RefKind::sha1:
        return "sha1";
    case RefKind::path:
        return "path";
    case RefKind::keychain_label:
        return "keychain_label";
    case RefKind::none:
        return "none";
    }
    return "none";
}
[[nodiscard]] constexpr std::string_view token(Resolve r) {
    switch (r) {
    case Resolve::resolved:
        return "resolved";
    case Resolve::not_found:
        return "not_found";
    case Resolve::unreadable:
        return "unreadable";
    case Resolve::not_a_certificate:
        return "not_a_certificate";
    case Resolve::unsupported_ref:
        return "unsupported_ref";
    case Resolve::not_attempted:
        return "not_attempted";
    }
    return "not_attempted";
}

/// The `value` of a key a source does not set (origin default).
inline constexpr std::string_view kOsDefault = "os_default";
inline constexpr std::string_view kImplementationDefault = "implementation_default";

/// `proto|family|implementation|role|origin|source_id|locator|scope|key|value`
struct Setting {
    Family family = Family::tls;
    std::string implementation;
    Role role = Role::unknown;
    Origin origin = Origin::unknown;
    std::string source_id;
    std::string locator; ///< the config file path with line, or the registry key
    std::string scope;   ///< the block the setting sits in (global, server block, Match, Host ...)
    std::string key;
    std::string value;
};

/// `binding|family|implementation|role|source_id|locator|scope|endpoint|ref_kind|ref|cert_id|resolve`
/// cert_id and resolve are filled by the action's resolver (a later stage); a parser leaves `-` and
/// not_attempted.
struct Binding {
    Family family = Family::tls;
    std::string implementation;
    Role role = Role::unknown;
    std::string source_id;
    std::string locator;
    std::string scope;
    std::string endpoint;
    RefKind ref_kind = RefKind::none;
    std::string ref;
    std::string cert_id = "-";
    Resolve resolve = Resolve::not_attempted;
};

using Row = std::variant<Setting, Binding>;
/// A sink that returns false stops the parser at once.
using RowSink = std::function<bool(const Row&)>;

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

enum class CoverageState { complete, partial, inaccessible, unsupported, not_attempted };

[[nodiscard]] constexpr std::string_view token(CoverageState s) {
    switch (s) {
    case CoverageState::complete:
        return "complete";
    case CoverageState::partial:
        return "partial";
    case CoverageState::inaccessible:
        return "inaccessible";
    case CoverageState::unsupported:
        return "unsupported";
    case CoverageState::not_attempted:
        return "not_attempted";
    }
    return "not_attempted";
}

/// Coverage reasons: the closed set a source can end with.
namespace reason {
inline constexpr std::string_view absent = "absent";
inline constexpr std::string_view unreadable = "unreadable";
inline constexpr std::string_view refused_mount = "refused_mount";
inline constexpr std::string_view config_over_parse_bound = "config_over_parse_bound";
inline constexpr std::string_view value_over_bound = "value_over_bound";
inline constexpr std::string_view include_depth = "include_depth";
inline constexpr std::string_view include_files = "include_files";
inline constexpr std::string_view include_entries = "include_entries";
inline constexpr std::string_view include_unsupported = "include_unsupported";
inline constexpr std::string_view include_path_refused = "include_path_refused";
inline constexpr std::string_view registry_child_cap = "registry_child_cap";
inline constexpr std::string_view registry_unanswered = "registry_unanswered";
inline constexpr std::string_view malformed_config = "malformed_config";
inline constexpr std::string_view malformed_xml = "malformed_xml";
inline constexpr std::string_view source_work_budget = "source_work_budget";
inline constexpr std::string_view no_fixed_location = "no_fixed_location";
inline constexpr std::string_view implicit_certificate_selection = "implicit_certificate_selection";
inline constexpr std::string_view no_system_policy_file = "no_system_policy_file";
inline constexpr std::string_view ipsec_policy_format = "ipsec_policy_format";
inline constexpr std::string_view profiles_not_readable = "profiles_not_readable";
inline constexpr std::string_view no_tls_keys_found = "no_tls_keys_found";
} // namespace reason

/// How one parser (or one source) ended. A non-complete state keeps its FIRST reason.
struct ParseEnd {
    bool interrupted = false; ///< the sink answered false, or the clock ran out
    CoverageState state = CoverageState::complete;
    std::string_view reason;

    void note(CoverageState s, std::string_view r) {
        if (state == CoverageState::complete) {
            state = s;
            reason = r;
        }
    }
    void partial(std::string_view r) { note(CoverageState::partial, r); }
};

[[nodiscard]] inline std::string coverage_row(std::string_view source_id, std::string_view source_kind,
                                              CoverageState state, std::string_view why, std::size_t rows) {
    std::string r = "coverage|";
    r += yuzu::shared::row_field(source_id);
    r += '|';
    r += yuzu::shared::row_field(source_kind);
    r += '|';
    r += token(state);
    r += '|';
    r += why.empty() ? std::string{"-"} : yuzu::shared::row_field(why);
    r += "|rows=" + std::to_string(rows);
    return r;
}

// ---------------------------------------------------------------------------
// Bounding and emission
// ---------------------------------------------------------------------------

namespace detail {
// Replaces an over-bound field with `-` and notes its byte length in `scope`. True when replaced.
inline bool bound_field(std::string& field, std::size_t max, std::string_view name, std::string& scope) {
    if (field.size() <= max)
        return false;
    const auto bytes = field.size();
    field = "-";
    scope += ";";
    scope += name;
    scope += "_bytes=" + std::to_string(bytes);
    return true;
}
} // namespace detail

/// Applies the bounds of this header to a row in place; true when any field was replaced.
inline bool bound_row(Row& row) {
    bool cut = false;
    if (auto* s = std::get_if<Setting>(&row)) {
        cut |= detail::bound_field(s->scope, kMaxProtoMetaBytes, "scope", s->scope);
        cut |= detail::bound_field(s->value, kMaxProtoValueBytes, "value", s->scope);
        cut |= detail::bound_field(s->locator, kMaxProtoMetaBytes, "locator", s->scope);
        cut |= detail::bound_field(s->key, kMaxProtoMetaBytes, "key", s->scope);
    } else if (auto* b = std::get_if<Binding>(&row)) {
        cut |= detail::bound_field(b->scope, kMaxProtoMetaBytes, "scope", b->scope);
        cut |= detail::bound_field(b->ref, kMaxProtoValueBytes, "ref", b->scope);
        cut |= detail::bound_field(b->locator, kMaxProtoMetaBytes, "locator", b->scope);
        cut |= detail::bound_field(b->endpoint, kMaxProtoMetaBytes, "endpoint", b->scope);
    }
    return cut;
}

/// The one way a parser leaves a row: bounds it, notes value_over_bound, offers it to the sink.
/// emit() returns false once the sink refused a row; the parser must then stop.
class Emitter {
public:
    Emitter(const RowSink& sink, ParseEnd& end) : sink_(sink), end_(end) {}

    [[nodiscard]] bool emit(Row row) {
        if (end_.interrupted)
            return false;
        if (bound_row(row))
            end_.partial(reason::value_over_bound);
        if (!sink_(row)) {
            end_.interrupted = true;
            return false;
        }
        ++rows_;
        return true;
    }
    [[nodiscard]] std::size_t rows() const { return rows_; }

private:
    const RowSink& sink_;
    ParseEnd& end_;
    std::size_t rows_ = 0;
};

// ---------------------------------------------------------------------------
// Row formatters
// ---------------------------------------------------------------------------

namespace detail {
inline std::string field(std::string_view v) {
    if (v.empty())
        return "-";
    std::string s(v);
    yuzu::shared::scrub_wire_bytes(s);
    return yuzu::shared::row_field(s);
}
} // namespace detail

[[nodiscard]] inline std::string format_row(const Setting& s) {
    std::string r = "proto|";
    r += token(s.family);
    r += '|' + detail::field(s.implementation);
    r += '|';
    r += token(s.role);
    r += '|';
    r += token(s.origin);
    r += '|' + detail::field(s.source_id) + '|' + detail::field(s.locator) + '|' + detail::field(s.scope) + '|' +
         detail::field(s.key) + '|' + detail::field(s.value);
    return r;
}

[[nodiscard]] inline std::string format_row(const Binding& b) {
    std::string r = "binding|";
    r += token(b.family);
    r += '|' + detail::field(b.implementation);
    r += '|';
    r += token(b.role);
    r += '|' + detail::field(b.source_id) + '|' + detail::field(b.locator) + '|' + detail::field(b.scope) + '|' +
         detail::field(b.endpoint) + '|';
    r += token(b.ref_kind);
    r += '|' + detail::field(b.ref) + '|' + detail::field(b.cert_id) + '|';
    r += token(b.resolve);
    return r;
}

[[nodiscard]] inline std::string format_row(const Row& row) {
    return std::visit([](const auto& r) { return format_row(r); }, row);
}

// ---------------------------------------------------------------------------
// Allow-lists
// ---------------------------------------------------------------------------

/// A source's constexpr list of the lowercase keys its parser may copy into the model. Everything
/// else in a file (secrets above all) is dropped unparsed.
using AllowList = std::span<const std::string_view>;

[[nodiscard]] inline std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (auto& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

[[nodiscard]] inline bool allow_listed(AllowList list, std::string_view key) {
    const auto k = lower_ascii(key);
    return std::find(list.begin(), list.end(), std::string_view{k}) != list.end();
}

} // namespace yuzu::certificates_protocols
