#pragma once

// protocols_model.hpp -- the row model of the certificates plugin's protocol and binding report:
// what a device is CONFIGURED to speak (a `proto` row) and which certificate a service is
// CONFIGURED to present (a `binding` row). Header-only, portable, no I/O.
//
// A proto row is evidence scoped to its SOURCE, never a device-wide claim: a key a source does not
// set is one row with origin `default` and value `os_default` or `implementation_default`, never a
// guessed protocol list; a default inferred from a file is emitted only for a source read whole
// (emit_default_if_complete). Proto and binding rows of one server block share source_id and scope. A binding
// row is a certificate a service NAMES, and its `use` says which way: presented (the service shows it to
// its peers) or trust_anchor (the service trusts it to verify the certificates others show); a trust
// anchor is never the certificate a server presents.
//
// ORDER AND PRECEDENCE. Rows are emitted in file order. A later row of the same source, scope and key
// supersedes an earlier one (last value wins), except OpenSSH, where the first value of a keyword in a scope
// wins and only it is emitted.
//
// Parsers hand rows to a RowSink one at a time and keep no row list; a sink that answers false stops
// the parser at once (`Emitter::emit` returns false and records `interrupted`). EVERY ROW FITS A
// SLICE: a value or reference over kMaxProtoValueBytes, or any other free-text field over
// kMaxProtoMetaBytes, is written `-` with its byte length in the `scope` detail and makes the source
// partial (reason value_over_bound), so kMaxProtoRowBytes bounds the largest row a source can emit.
//
// Secrets: a parser copies only the keys of its constexpr allow-list into a Setting; nothing else of a
// file reaches the model (see AllowList). Two parsers copy a name an administrator chose and are the
// exceptions: parse_crypto_policy_name copies the first meaningful line of a crypto-policies file (the policy
// and sub-policies in force) and parse_gnutls_config copies every `[priorities]` key with its value (the
// priority strings the configuration names). Each emits that text as a Setting's name or value and nothing
// else of the file, bounded by kMaxProtoValueBytes like every value. Of what is copied, a certificate
// reference is cut by make_binding and a setting value that names a PIN is withheld by make_setting, the one
// constructor of each, so no emitter shows either.

#include <cert_coverage.hpp>
#include <row_field.hpp>
#include <wire_utf8.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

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
enum class RefKind { sha1, path, none };
/// What the action's resolver found when it read the certificate a binding names. `unsupported_ref`: a
/// reference of a kind the report never reads: one make_binding cut (a URI form, a PIN), an ssh key or
/// certificate path, a libreswan NSS nickname, a hash that is not a SHA-1, or a reference bound_row cut for its
/// size. `not_attempted`: nothing resolved it (a parser leaves it, a binding with no reference keeps it). The
/// rest are the resolver's answers (protocols_action.hpp).
enum class Resolve {
    unsupported_ref, not_attempted, resolved, not_found, unreadable, not_a_certificate, multiple_certificates,
    link_not_followed, refused_path, over_object_bound
};
enum class Use { presented, trust_anchor };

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
/// The family a spelling names (`tls`, `ssh`, `ipsec`; nothing for any other): the one place a family token is read,
/// over the one `token(Family)` table.
[[nodiscard]] constexpr std::optional<Family> family_named(std::string_view spelling) {
    for (const auto f : {Family::tls, Family::ssh, Family::ipsec})
        if (token(f) == spelling)
            return f;
    return std::nullopt;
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
    case RefKind::none:
        return "none";
    }
    return "none";
}
[[nodiscard]] constexpr std::string_view token(Resolve r) {
    switch (r) {
    case Resolve::unsupported_ref:
        return "unsupported_ref";
    case Resolve::not_attempted:
        return "not_attempted";
    case Resolve::resolved:
        return "resolved";
    case Resolve::not_found:
        return "not_found";
    case Resolve::unreadable:
        return "unreadable";
    case Resolve::not_a_certificate:
        return "not_a_certificate";
    case Resolve::multiple_certificates:
        return "multiple_certificates";
    case Resolve::link_not_followed:
        return "link_not_followed";
    case Resolve::refused_path:
        return "refused_path";
    case Resolve::over_object_bound:
        return "over_object_bound";
    }
    return "not_attempted";
}

/// EVERY `resolve` token a binding row can carry: the one table the definition, the README and the tests are
/// pinned to.
inline constexpr std::array kResolveTokens = {
    token(Resolve::unsupported_ref), token(Resolve::not_attempted), token(Resolve::resolved),
    token(Resolve::not_found), token(Resolve::unreadable), token(Resolve::not_a_certificate),
    token(Resolve::multiple_certificates), token(Resolve::link_not_followed), token(Resolve::refused_path),
    token(Resolve::over_object_bound)};

[[nodiscard]] constexpr std::string_view token(Use u) {
    switch (u) {
    case Use::presented:
        return "presented";
    case Use::trust_anchor:
        return "trust_anchor";
    }
    return "presented";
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
    /// The config file path with line, or the registry key. For a per-profile source (NetworkManager, OpenVPN) the
    /// file name is NOT used (it is usually a Wi-Fi name, a VPN name or a person): it is `<directory>/#<n>`, n the
    /// profile's position among the directory's byte-ordered matches.
    std::string locator;
    std::string scope; ///< the block the setting sits in (global, server block, Match, Host ...)
    std::string key;
    std::string value;
};

/// `binding|family|implementation|role|source_id|locator|scope|endpoint|ref_kind|ref|cert_id|resolve|use`
/// cert_id and resolve are filled by the action's resolver, which reads the referenced certificate; a
/// parser leaves `-` and not_attempted. `store` and `ref` are all the resolver needs of the parser.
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
    Use use = Use::presented; ///< presented, or trust_anchor for a CA a service trusts to verify its peers
    /// The system store a sha1 reference is looked up in (HTTP.sys SslCertStoreName, `Remote Desktop` for RDP,
    /// `Root` for an EAP trusted root); empty is the machine MY store. Not a column: only the resolver reads it.
    std::string store;
};

using Row = std::variant<Setting, Binding>;
/// A sink that returns false stops the parser at once.
using RowSink = std::function<bool(const Row&)>;

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

using CoverageState = ::yuzu::shared::cert::CoverageState; // the one typed state (agents/shared/cert_coverage.hpp)
using Reason = ::yuzu::shared::cert::Reason;

// ---------------------------------------------------------------------------
// Parser state that outlives a line
// ---------------------------------------------------------------------------
// A parser keeps state across lines (open blocks, the words of a statement, names the chain refers to). Its
// count and every string in it are bounded when captured, never after: one more ends the source (the parser
// stops and the source is partial, config_over_parse_bound). Memory held by a parser is then the row in hand
// plus these small bounds plus one file buffer per include level.

/// Open blocks (nginx blocks, Apache sections, swanctl path) a parser holds at once.
inline constexpr std::size_t kMaxBlockDepth = 32;
/// Words of one nginx statement held before its `;`: one more skips that statement alone (the source is partial).
inline constexpr std::size_t kMaxStatementWords = 1024;
/// Section names an openssl.cnf chain may name (ssl_conf section entries).
inline constexpr std::size_t kMaxOpensslScopeNames = 64;
/// Section headers of a keyfile handed to the INI reader, which builds a map of the whole file.
inline constexpr std::size_t kMaxIniSections = 64;

/// Coverage reasons: the closed set a source can end with.
namespace reason {
inline constexpr Reason absent = "absent";
inline constexpr Reason unreadable = "unreadable";
inline constexpr Reason refused_mount = "refused_mount";
inline constexpr Reason mount_table_unreadable = "mount_table_unreadable";
inline constexpr Reason link_not_followed = "link_not_followed";
inline constexpr Reason not_regular = "not_regular";
inline constexpr Reason config_over_parse_bound = "config_over_parse_bound";
inline constexpr Reason value_over_bound = "value_over_bound";
inline constexpr Reason include_depth = "include_depth";
inline constexpr Reason include_files = "include_files";
inline constexpr Reason include_entries = "include_entries";
inline constexpr Reason include_unsupported = "include_unsupported";
inline constexpr Reason include_path_refused = "include_path_refused";
inline constexpr Reason unsupported_layout = "unsupported_layout";
inline constexpr Reason named_file_absent = "named_file_absent";
inline constexpr Reason unsupported_encoding = "unsupported_encoding";
inline constexpr Reason registry_child_cap = "registry_child_cap";
inline constexpr Reason malformed_config = "malformed_config";
inline constexpr Reason malformed_xml = "malformed_xml";
inline constexpr Reason block_ref_cap = "block_ref_cap";
inline constexpr Reason path_unresolved = "path_unresolved";
inline constexpr Reason binary_plist_unsupported = "binary_plist_unsupported";
inline constexpr Reason no_fixed_location = "no_fixed_location";
inline constexpr Reason implicit_certificate_selection = "implicit_certificate_selection";
inline constexpr Reason no_system_policy_file = "no_system_policy_file";
inline constexpr Reason ipsec_policy_format = "ipsec_policy_format";
inline constexpr Reason profiles_not_readable = "profiles_not_readable";
inline constexpr Reason winrm_listener_format = "winrm_listener_format";
inline constexpr Reason permission_denied = "permission_denied";
inline constexpr Reason changed = "changed";
inline constexpr Reason source_row_cap = "source_row_cap";
inline constexpr Reason binding_unresolved = "binding_unresolved";
inline constexpr Reason source_changed = "source_changed";
inline constexpr Reason source_work_budget = "source_work_budget";
inline constexpr Reason source_failed = "source_failed";
inline constexpr Reason no_source_here = "no_source_here";
} // namespace reason

/// The three bounded-call causes (yuzu::agent::bounded_cause): the cause a source names when an agent-core call did not
/// answer, and the coverage reason of a source whose second slice did not get an answer either.
namespace bounded_reason {
inline constexpr Reason deadline_exceeded = "deadline_exceeded";
inline constexpr Reason call_in_progress = "call_in_progress";
inline constexpr Reason abandoned_call_pending = "abandoned_call_pending";
} // namespace bounded_reason

/// How one parser (or one source) ended. A non-complete state keeps its FIRST reason.
struct ParseEnd {
    bool interrupted = false; ///< the sink answered false, or the clock ran out
    ::yuzu::shared::cert::CoverageTally tally; ///< every status the source met, in first-met order
    /// The bounded_cause token of the boundary call that did not answer. The source stopped there and the call is no
    /// coverage status: the next slice asks it again (certificates_discover.hpp, Chunk::unanswered).
    std::string_view unanswered{};

    void note(CoverageState s, Reason r) { tally.add(s, r); }
    void partial(Reason r) { note(CoverageState::partial, r); }
    [[nodiscard]] CoverageState state() const noexcept { return tally.state(); }
    [[nodiscard]] Reason reason() const noexcept { return tally.first_reason(); }
};

// ---------------------------------------------------------------------------
// Bounding and emission
// ---------------------------------------------------------------------------

namespace detail {
/// Overwrites a text buffer through a volatile pointer, so a compiler cannot drop the stores as dead, then
/// empties it. Used for a setting value or a reference that names a PIN before it is replaced. It zeroes the whole
/// CAPACITY, not just size(): a failed read clears the string before the wipe and a BOM is erased from the
/// front, and in both the secret bytes sit past size(). (Earlier heap blocks the string grew out of are freed,
/// not wiped: #9493.)
inline void wipe(std::string& s) {
    s.resize(s.capacity());
    volatile char* p = s.data();
    for (std::size_t i = 0; i < s.size(); ++i)
        p[i] = 0;
    s.clear();
}

/// What a row whose value is withheld for naming a PIN appends to its scope.
inline constexpr std::string_view kPinWithheldNote = ";value_withheld=pin_name";

/// True when `text` names a PKCS#11 PIN (`pin-value` or `pin-source`, ASCII case folded) anywhere in it. The one
/// spelling list: opaque_ref (references) and make_setting (setting values) both test it here.
[[nodiscard]] inline bool names_pin(std::string_view text) {
    const auto names = [&](std::string_view lower_needle) {
        return std::search(text.begin(), text.end(), lower_needle.begin(), lower_needle.end(), [](char a, char b) {
                   return std::tolower(static_cast<unsigned char>(a)) == b;
               }) != text.end();
    };
    return names("pin-value") || names("pin-source");
}

// Replaces an over-bound field with `-` and appends the note of its byte length to `notes` (bound_scope puts the notes
// into the scope). True when replaced. The
// replacement is swapped in, not assigned: an assignment keeps the old heap capacity (it only shrinks size()),
// so a row a parser retains would still hold the whole token.
inline bool bound_field(std::string& field, std::size_t max, std::string_view name, std::string& notes) {
    if (field.size() <= max)
        return false;
    const auto bytes = field.size();
    std::string("-").swap(field);
    notes += ";";
    notes += name;
    notes += "_bytes=" + std::to_string(bytes);
    return true;
}

/// Joins the notes of the fields a row cut (`;<field>_bytes=<n>`, in the order the fields were cut) onto its scope, the
/// scope last: a scope over kMaxProtoMetaBytes, or one that cannot hold the notes within it, is itself replaced by `-`
/// with its own note first, so a scope is never larger than the bound once the notes are in it. True when the scope was
/// replaced.
inline bool bound_scope(std::string& scope, const std::string& notes) {
    const bool cut = scope.size() + notes.size() > kMaxProtoMetaBytes;
    std::string head;
    if (cut) {
        head = ";scope_bytes=" + std::to_string(scope.size());
        std::string("-").swap(scope);
    }
    scope += head;
    scope += notes;
    return cut;
}
} // namespace detail

/// Applies the bounds of this header to a setting in place; true when any field was replaced.
inline bool bound_row(Setting& s) {
    std::string notes;
    bool cut = false;
    cut |= detail::bound_field(s.value, kMaxProtoValueBytes, "value", notes);
    cut |= detail::bound_field(s.locator, kMaxProtoMetaBytes, "locator", notes);
    cut |= detail::bound_field(s.key, kMaxProtoMetaBytes, "key", notes);
    // the withheld-value note leads the notes, so a scope cut keeps it
    if (std::string_view{s.scope}.ends_with(detail::kPinWithheldNote)) {
        s.scope.resize(s.scope.size() - detail::kPinWithheldNote.size());
        notes.insert(0, detail::kPinWithheldNote);
    }
    return detail::bound_scope(s.scope, notes) || cut;
}

/// The same for a binding. A parser that must RETAIN a binding (a pending certificate reference) bounds it
/// with this before keeping it, so what it holds is never larger than the row it will become.
inline bool bound_row(Binding& b) {
    std::string notes;
    bool cut = false;
    // a reference cut to `-` names nothing the resolver could read: it must not answer refused_path or the like
    if (detail::bound_field(b.ref, kMaxProtoValueBytes, "ref", notes)) {
        b.resolve = Resolve::unsupported_ref;
        cut = true;
    }
    cut |= detail::bound_field(b.locator, kMaxProtoMetaBytes, "locator", notes);
    cut |= detail::bound_field(b.endpoint, kMaxProtoMetaBytes, "endpoint", notes);
    return detail::bound_scope(b.scope, notes) || cut;
}

inline bool bound_row(Row& row) {
    return std::visit([](auto& r) { return bound_row(r); }, row);
}

namespace detail {
/// True when `name` is small enough to keep (kMaxProtoMetaBytes); otherwise the source is partial with
/// config_over_parse_bound and the caller stops the parse.
[[nodiscard]] inline bool name_fits(std::string_view name, ParseEnd& end) {
    if (name.size() <= kMaxProtoMetaBytes)
        return true;
    end.partial(reason::config_over_parse_bound);
    return false;
}

/// True when a block named `name` may be opened on a stack of `depth`: under kMaxBlockDepth and a kept name.
[[nodiscard]] inline bool may_open(std::size_t depth, std::string_view name, ParseEnd& end) {
    if (depth < kMaxBlockDepth)
        return name_fits(name, end);
    end.partial(reason::config_over_parse_bound);
    return false;
}
} // namespace detail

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
        return true;
    }
    [[nodiscard]] ParseEnd& end() { return end_; }

private:
    const RowSink& sink_;
    ParseEnd& end_;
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
    r += '|';
    r += token(b.use);
    return r;
}

[[nodiscard]] inline std::string format_row(const Row& row) {
    return std::visit([](const auto& r) { return format_row(r); }, row);
}

// ---------------------------------------------------------------------------
// What every parser is handed
// ---------------------------------------------------------------------------

/// The file (or registry key) a parser is reading: the identity every row of it carries.
struct FileCtx {
    std::string_view source_id;
    std::string_view implementation;
    Family family = Family::tls;
    std::string path; ///< config file path, or registry key path; the row's locator before `:line`
};

/// A parser's only window onto other files: asks the leg to read each file the pattern names (resolved
/// by the leg against the including file's context, bounded, in deterministic order) and to call
/// `parse_one(text, path)` while that file's buffer is held. Returns false when the parse must stop.
using IncludeParse = std::function<bool(std::string_view text, std::string_view path)>;
using IncludeFn = std::function<bool(std::string_view pattern, const IncludeParse& parse_one)>;

/// The one way a parser follows an include: every file `pattern` names is handed to `parse(text, child)`, `child`
/// being the including file's context with the included file's own path. With no include function nothing is read
/// and the source ends partial with include_unsupported (the parse goes on: true). False when the include function
/// or the sink asks the parse to stop.
template <typename Parse>
[[nodiscard]] inline bool follow_include(const IncludeFn& inc, std::string_view pattern, const FileCtx& f, Emitter& out,
                                         Parse&& parse) {
    if (!inc) {
        out.end().partial(reason::include_unsupported);
        return true;
    }
    return inc(pattern, [&](std::string_view sub, std::string_view path) {
        FileCtx child = f;
        child.path = std::string(path);
        return parse(sub, child);
    });
}

[[nodiscard]] inline std::string locator_of(const FileCtx& f, std::size_t line) {
    return line == 0 ? f.path : f.path + ":" + std::to_string(line);
}

/// EVERY setting passes here (`s.value =` is written nowhere else), so no emitter can show a value that names a
/// PIN: a value naming `pin-value` or `pin-source` (a PKCS#11 URI inside an ssl_conf_command value, say) is
/// withheld as `-`, its buffer wiped first and then released with its capacity, and the row says why:
/// `;value_withheld=pin_name` in its scope, so it never reads as an empty value. Origin and the source's coverage
/// are untouched: the row keeps its key and locator. Only a PIN name withholds; a URI-form value without one (a key path, a cipher list) is
/// shown as written.
[[nodiscard]] inline Setting make_setting(const FileCtx& f, Role role, Origin origin, std::size_t line,
                                          std::string scope, std::string key, std::string value) {
    if (detail::names_pin(value)) {
        scope += detail::kPinWithheldNote;
        detail::wipe(value);
        std::string("-").swap(value);
    }
    Setting s;
    s.family = f.family;
    s.implementation = std::string(f.implementation);
    s.role = role;
    s.origin = origin;
    s.source_id = std::string(f.source_id);
    s.locator = locator_of(f, line);
    s.scope = std::move(scope);
    s.key = std::move(key);
    s.value = std::move(value);
    return s;
}

namespace detail {
/// The URI schemes a certificate reference is written in. A `name:rest` with another name is a file or a
/// `token:nickname`, not a URI.
inline constexpr std::array<std::string_view, 7> kUriSchemes = {"pkcs11", "engine", "data", "store", "blob",
                                                                "keystore", "file"};

/// The scheme of a URI-form reference: one of kUriSchemes (ASCII case folded) and a `:`, or any scheme name
/// (RFC 3986: a letter, then letters, digits, `+`, `-` or `.`) followed by `://`, whose authority can hold a
/// password. One letter and a `:` is a Windows drive, not a scheme. It is read past leading blanks, control bytes
/// and quote characters, which a quoted value (`" pkcs11:..."`) keeps and a reader strips. Empty when the
/// reference is not URI-form.
[[nodiscard]] inline std::string_view uri_scheme(std::string_view r) {
    std::size_t skip = 0;
    while (skip < r.size() && (static_cast<unsigned char>(r[skip]) <= ' ' || r[skip] == 0x7f || r[skip] == '"' || r[skip] == '\''))
        ++skip;
    r.remove_prefix(skip);
    if (r.empty() || std::isalpha(static_cast<unsigned char>(r[0])) == 0)
        return {};
    std::size_t i = 1;
    while (i < r.size() && (std::isalnum(static_cast<unsigned char>(r[i])) != 0 || r[i] == '+' || r[i] == '-' || r[i] == '.'))
        ++i;
    if (i < 2 || i >= r.size() || r[i] != ':')
        return {};
    const auto name = r.substr(0, i);
    const bool listed = std::ranges::any_of(kUriSchemes, [&](std::string_view scheme) {
        return std::ranges::equal(name, scheme, [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == b; });
    });
    return listed || r.substr(i + 1).starts_with("//") ? name : std::string_view{};
}

/// What a row may show of a certificate reference that can carry a secret: nullopt when the reference may
/// be shown as written, else the only text of it that may be. A URI-form reference is cut to its scheme
/// (`pkcs11:`): the rest can carry a PIN (pin-value, pin-source) or inline key material (`data:`), and no read
/// can follow it anyway. A reference that is not URI-form but names a PIN (a URI behind other text) is `-`.
[[nodiscard]] inline std::optional<std::string> opaque_ref(std::string_view ref) {
    if (const auto scheme = uri_scheme(ref); !scheme.empty())
        return std::string(scheme) + ":";
    if (names_pin(ref))
        return std::string("-");
    return std::nullopt;
}
} // namespace detail

/// EVERY binding passes here, so no call site can show a reference in full that opaque_ref cuts: the binding
/// takes the cut reference and the text is never copied (it stays in the buffer `ref` views, the file's own for a
/// parser), and the binding's resolve is `unsupported_ref`.
[[nodiscard]] inline Binding make_binding(const FileCtx& f, Role role, std::size_t line, std::string scope,
                                          std::string endpoint, RefKind kind, std::string_view ref,
                                          Use use = Use::presented) {
    Binding b;
    auto cut = detail::opaque_ref(ref);
    if (cut)
        b.resolve = Resolve::unsupported_ref;
    b.family = f.family;
    b.implementation = std::string(f.implementation);
    b.role = role;
    b.source_id = std::string(f.source_id);
    b.locator = locator_of(f, line);
    b.scope = std::move(scope);
    b.endpoint = std::move(endpoint);
    b.ref_kind = kind;
    b.ref = cut ? std::move(*cut) : std::string(ref);
    b.use = use;
    return b;
}

/// A key the source does not set: one row, origin default, never a guessed protocol list.
[[nodiscard]] inline Setting make_default(const FileCtx& f, Role role, std::string scope, std::string key,
                                          std::string_view value) {
    return make_setting(f, role, Origin::default_, 0, std::move(scope), std::move(key), std::string(value));
}

/// A key a FILE source does not set, said as one default row. That is an inference from absence, so it holds
/// only while the source has ended complete so far: with a file anywhere in it unread (an include the agent
/// cannot open, a link or mount refused, a missing or UTF-16 file, a cut listing, an over-bound value), the key
/// may be set in the part not read. Then nothing is emitted and the answer is true (not a stop). Every default
/// inferred from a whole file goes through here; a default that is the answer of one registry read does not.
[[nodiscard]] inline bool emit_default_if_complete(Emitter& out, const FileCtx& f, Role role, std::string scope,
                                                   std::string key, std::string_view value) {
    if (out.end().state() != CoverageState::complete)
        return true; // (an interrupted emitter refuses the row itself)
    return out.emit(make_default(f, role, std::move(scope), std::move(key), value));
}

namespace detail {
inline std::string join_args(const std::vector<std::string>& args, std::size_t from = 0) {
    std::string out;
    std::size_t total = 0;
    for (std::size_t i = from; i < args.size(); ++i)
        total += args[i].size() + 1;
    out.reserve(total); // grown once: a statement at the word bound is not held twice while it is joined
    for (std::size_t i = from; i < args.size(); ++i) {
        if (!out.empty())
            out += ' ';
        out += args[i];
    }
    return out;
}
} // namespace detail

[[nodiscard]] inline std::string_view trim(std::string_view s) {
    constexpr std::string_view ws = " \t\r\n\f\v";
    const auto b = s.find_first_not_of(ws);
    if (b == std::string_view::npos)
        return {};
    return s.substr(b, s.find_last_not_of(ws) - b + 1);
}

/// Calls f(line_number, line) for each line (LF or CRLF; a final line without a newline counts).
/// Stops and returns false when f does.
template <class F>
bool for_each_line(std::string_view text, F&& f) {
    std::size_t pos = 0, no = 0;
    while (pos < text.size()) {
        auto nl = text.find('\n', pos);
        if (nl == std::string_view::npos)
            nl = text.size();
        auto line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        pos = nl + 1;
        if (!f(++no, line))
            return false;
    }
    return true;
}

/// How for_each_logical_line treats a line that starts with a comment mark. `joined`: a trailing backslash
/// joins the next line even from a comment (Apache, openssl.cnf). `standalone`: java.util.Properties, where a
/// comment line starting a logical line (first non-blank `#` or `!`) is never continued, so the property
/// after it is kept.
enum class LogicalComments { joined, standalone };

/// One logical line: physical lines joined across a trailing backslash (a continuation's leading
/// blanks dropped), as java.security and many other formats do. f(first_line_number, logical_line).
template <class F>
bool for_each_logical_line(std::string_view text, F&& f, LogicalComments comments = LogicalComments::joined) {
    std::string acc;
    std::size_t first = 0;
    bool open = false;
    const bool ok = for_each_line(text, [&](std::size_t no, std::string_view line) {
        if (!open)
            first = no;
        const bool comment = comments == LogicalComments::standalone && !open &&
                             (trim(line).starts_with('#') || trim(line).starts_with('!'));
        if (comment)
            return f(no, line);
        const bool cont = !line.empty() && line.back() == '\\';
        if (cont)
            line.remove_suffix(1);
        acc += open ? std::string(trim(line)) : std::string(line);
        open = cont;
        if (cont)
            return true;
        const bool r = f(first, std::string_view(acc));
        acc.clear();
        return r;
    });
    if (ok && open)
        return f(first, std::string_view(acc));
    return ok;
}

// ---------------------------------------------------------------------------
// Allow-lists
// ---------------------------------------------------------------------------

/// A source's constexpr list of the lowercase keys its parser may copy into the model. Everything
/// else in a file (secrets above all) is dropped unparsed.
using AllowList = std::span<const std::string_view>;

/// `s` with the letters A to Z in lower case and every other byte as it is: ASCII only, whatever the C locale.
[[nodiscard]] inline std::string lower_ascii(std::string_view s) {
    std::string out(s);
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    return out;
}

[[nodiscard]] inline bool allow_listed(AllowList list, std::string_view key) {
    const auto k = lower_ascii(key);
    return std::find(list.begin(), list.end(), std::string_view{k}) != list.end();
}

} // namespace yuzu::certificates_protocols
