#pragma once

// protocols_parsers_tls.hpp -- pure parsers for the OS-level TLS configuration sources: the SCHANNEL
// registry values, openssl.cnf (with `.include`), the crypto-policies back-ends that carry TLS
// settings (opensslcnf, gnutls, nss, java), the GnuTLS config and java.security. Strings in, rows out
// through the Emitter; no I/O, no retained row list. Every parser copies only the keys of its
// constexpr allow-list and drops every other line unparsed.
//
// The formats come from the vendors' documentation and are tested against constructed fixtures, not captures.
// A source whose format no capture proves is not parsed at all: win.winrm, win.ipsec, mac.profiles and
// mac.managed_prefs are `unsupported` coverage rows with closed reasons (protocols_legs.hpp). An approximation of
// a grammar emits what it cannot evaluate as written with origin explicit.

#include "protocols_model.hpp"

#include <yuzu/agent/win_registry_read.hpp>

#include <array>
#include <cctype>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::certificates_protocols {

// ---------------------------------------------------------------------------
// SCHANNEL (Windows registry)
// ---------------------------------------------------------------------------

namespace detail {

// The registry value types and Win32 errors this report reads, named once.
inline constexpr std::uint32_t kRegSz = 1;      ///< REG_SZ
inline constexpr std::uint32_t kRegBinary = 3;  ///< REG_BINARY
inline constexpr std::uint32_t kRegDword = 4;   ///< REG_DWORD
inline constexpr std::uint32_t kRegQword = 11;  ///< REG_QWORD
/// ERROR_FILE_NOT_FOUND: the ONLY error that means a value or a key is absent (or a child was deleted since it
/// was listed). Every other error, ERROR_ACCESS_DENIED (5) above all, is a read that failed.
inline constexpr std::uint32_t kErrorFileNotFound = 2;
/// ERROR_PATH_NOT_FOUND: the key itself is missing (an empty answer, as with ERROR_FILE_NOT_FOUND).
inline constexpr std::uint32_t kErrorPathNotFound = 3;
/// ERROR_ACCESS_DENIED: the agent may not read the key or the value. A key, child or value that answers it ends the
/// source with `permission_denied` rather than `unreadable`.
inline constexpr std::uint32_t kErrorAccessDenied = 5;

/// The coverage reason of a registry key, child or value that answered `win_error` (never 2 or 3; 0 when the error is not
/// known, which reads `unreadable`).
[[nodiscard]] inline Reason refusal_reason(std::uint32_t win_error) {
    return win_error == kErrorAccessDenied ? reason::permission_denied : reason::unreadable;
}

inline std::string hex_lower(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        out += kHex[b >> 4];
        out += kHex[b & 0xF];
    }
    return out;
}

/// A certificate thumbprint as the registry or a UI shows it (hex, optionally spaced or colon
/// separated, either case) -> 40 lowercase hex; nullopt when it is not exactly a SHA-1.
[[nodiscard]] inline std::optional<std::string> normalize_thumbprint(std::string_view s) {
    std::string out;
    for (const char c : s) {
        if (c == ' ' || c == ':')
            continue;
        if (std::isxdigit(static_cast<unsigned char>(c)) == 0)
            return std::nullopt;
        out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (out.size() != 40)
        return std::nullopt;
    return out;
}

/// The four answers of reading one registry value, shared by every registry parser:
///   value       read cleanly (the type may still be the wrong one for the caller: see reg_number, reg_sha1);
///   absent      the value is not there (ERROR_FILE_NOT_FOUND): the caller's default applies;
///   invalid     the value is there but its data is not usable (wrong type, too short or over the cap);
///   unreadable  the query failed (ERROR_ACCESS_DENIED, ...): never read as absent, no default row; the query's
///               error is carried (`win_error`) and names the reason through refusal_reason.
enum class RegState { value, absent, invalid, unreadable };

struct RegProbe {
    RegState state = RegState::absent;
    const yuzu::agent::win::RegValue* value = nullptr; ///< set for `value` and `invalid`
    std::uint32_t win_error = 0;                       ///< set for `unreadable`: the error of the query
};

/// agent-core reports a value it could not query as not present WITH the error of the query, and a value whose
/// data it did not return (ERROR_INVALID_DATA 13, ERROR_MORE_DATA 234) as present with that error. A value the
/// answer does not list is absent.
[[nodiscard]] inline RegProbe reg_probe(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    for (const auto& v : k.values) {
        if (v.name != name)
            continue;
        if (!v.present)
            return v.win_error == kErrorFileNotFound ? RegProbe{RegState::absent, nullptr, 0}
                                                     : RegProbe{RegState::unreadable, nullptr, v.win_error};
        return {v.win_error == 0 ? RegState::value : RegState::invalid, &v};
    }
    return {};
}

/// A REG_DWORD or REG_QWORD value; any other type is `invalid`.
struct RegNumber {
    RegState state = RegState::absent;
    std::uint64_t n = 0;
    std::uint32_t win_error = 0; ///< set for `unreadable`
};
[[nodiscard]] inline RegNumber reg_number(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    const auto p = reg_probe(k, name);
    if (p.state != RegState::value)
        return {p.state, 0, p.win_error};
    if (p.value->type != kRegDword && p.value->type != kRegQword)
        return {RegState::invalid, 0, 0};
    return {RegState::value, p.value->number, 0};
}

/// A SHA-1 held either as 20 REG_BINARY bytes or as a REG_SZ hex string; anything else, or the wrong size or
/// digits, is `invalid`. `hex` is 40 lowercase hex when the state is `value`.
struct RegSha1 {
    RegState state = RegState::absent;
    std::string hex;
    std::uint32_t win_error = 0; ///< set for `unreadable`
};
[[nodiscard]] inline RegSha1 reg_sha1(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    const auto p = reg_probe(k, name);
    if (p.state != RegState::value)
        return {p.state, {}, p.win_error};
    if (p.value->type == kRegBinary && p.value->bytes.size() == 20)
        return {RegState::value, hex_lower(p.value->bytes), 0};
    if (p.value->type == kRegSz)
        if (auto h = normalize_thumbprint(p.value->text))
            return {RegState::value, std::move(*h), 0};
    return {RegState::invalid, {}, 0};
}

/// How a CHILD key of an each_child read answered: read, gone (ERROR_FILE_NOT_FOUND: deleted since it was
/// listed, so not there) or refused (any other error: it was there and could not be opened).
enum class ChildState { read, gone, refused };
[[nodiscard]] inline ChildState child_state(const yuzu::agent::win::RegKeyValues& k) {
    return k.win_error == 0 ? ChildState::read : k.win_error == kErrorFileNotFound ? ChildState::gone : ChildState::refused;
}

/// A key whose value could not be read: origin unknown, value `unreadable`, and the source says so (it is never
/// complete, and no default row stands in for what could not be read).
[[nodiscard]] inline bool emit_unreadable(Emitter& out, const FileCtx& where, Role role, const std::string& scope,
                                          std::string key, std::uint32_t win_error = 0) {
    out.end().note(CoverageState::inaccessible, refusal_reason(win_error));
    return out.emit(make_setting(where, role, Origin::unknown, 0, scope, std::move(key), "unreadable"));
}

/// The locator of one value of one child: the key path, the child and the value name.
[[nodiscard]] inline FileCtx value_where(const FileCtx& f, const yuzu::agent::win::RegKeyValues& k, std::string_view value_name) {
    FileCtx where = f;
    where.path = f.path + (k.child.empty() ? "" : "\\" + k.child) + "\\" + std::string(value_name);
    return where;
}

/// One `<key>` row from a DWORD that means yes (non-zero) or no (zero).
[[nodiscard]] inline bool emit_yes_no(Emitter& out, const FileCtx& f, Role role, const std::string& scope,
                                      const yuzu::agent::win::RegKeyValues& k, std::string_view value_name,
                                      std::string_view key) {
    const auto n = reg_number(k, value_name);
    const FileCtx where = value_where(f, k, value_name);
    switch (n.state) {
    case RegState::invalid:
        return out.emit(make_setting(where, role, Origin::unknown, 0, scope, std::string(key), "invalid_type"));
    case RegState::unreadable:
        return emit_unreadable(out, where, role, scope, std::string(key), n.win_error);
    case RegState::absent:
        return out.emit(make_default(where, role, scope, std::string(key), kOsDefault));
    case RegState::value:
        break;
    }
    return out.emit(make_setting(where, role, Origin::explicit_, 0, scope, std::string(key), n.n == 0 ? "no" : "yes"));
}

[[nodiscard]] inline std::optional<Role> schannel_role(std::string_view child) {
    const auto c = lower_ascii(child);
    if (c == "client")
        return Role::client;
    if (c == "server")
        return Role::server;
    return std::nullopt;
}

} // namespace detail

/// One SCHANNEL protocol: `children` are the immediate children (Client, Server) of
/// `...\SCHANNEL\Protocols\<protocol>` with their Enabled and DisabledByDefault values. Enabled is
/// 0 (off), 1 or 0xFFFFFFFF (on). A key or value that is ABSENT (ERROR_FILE_NOT_FOUND) gives origin default
/// and claims nothing: a role with no key gets one `enabled` default row, and a protocol with neither role one
/// for both. A key or value that could not be READ (any other error) gets no default row: its rows are origin
/// unknown with value `unreadable`, and the source is inaccessible. `f.path` is the protocol key's path.
/// `listing_cut`: the child listing stopped at its cap, so a role it does not name may exist: no default row
/// stands in for it.
inline bool parse_schannel_protocol(const FileCtx& f, std::string_view protocol,
                                    std::span<const yuzu::agent::win::RegKeyValues> children, Emitter& out,
                                    bool listing_cut = false) {
    const std::string scope = "protocol=" + std::string(protocol);
    bool client = false, server = false; // the role's key is there, or could not be read: no default stands in
    for (const auto& k : children) {
        const auto role = detail::schannel_role(k.child);
        const auto state = detail::child_state(k);
        if (!role || state == detail::ChildState::gone) // deleted since it was listed: not there
            continue;
        (*role == Role::client ? client : server) = true;
        if (state == detail::ChildState::refused) {
            for (const std::string_view key : {"enabled", "disabled_by_default"})
                if (!detail::emit_unreadable(out, detail::value_where(f, k, key == "enabled" ? "Enabled" : "DisabledByDefault"),
                                             *role, scope, std::string(key), k.win_error))
                    return false;
            continue;
        }
        if (!detail::emit_yes_no(out, f, *role, scope, k, "Enabled", "enabled") ||
            !detail::emit_yes_no(out, f, *role, scope, k, "DisabledByDefault", "disabled_by_default"))
            return false;
    }
    if (listing_cut)
        return true; // absence is not proven by a listing that was cut
    if (!client && !server)
        return out.emit(make_default(f, Role::both, scope, "enabled", kOsDefault));
    for (const auto [seen, role] : {std::pair{client, Role::client}, std::pair{server, Role::server}})
        if (!seen && !out.emit(make_default(f, role, scope, "enabled", kOsDefault)))
            return false;
    return true;
}

/// SCHANNEL Ciphers, Hashes or KeyExchangeAlgorithms: each child is one algorithm with an Enabled
/// value. `kind` is `cipher`, `hash` or `kex`. A branch with no algorithm child sets nothing: one default row
/// at scope `<kind>`, unless the listing was cut (`listing_cut`: an algorithm it does not name may exist). A child
/// that could not be read is one `unreadable` row, never a default.
inline bool parse_schannel_algorithms(const FileCtx& f, std::string_view kind,
                                      std::span<const yuzu::agent::win::RegKeyValues> children, Emitter& out,
                                      bool listing_cut = false) {
    bool any = false;
    for (const auto& k : children) {
        const auto state = detail::child_state(k);
        if (state == detail::ChildState::gone)
            continue;
        any = true;
        const std::string scope = std::string(kind) + "=" + k.child;
        if (state == detail::ChildState::refused) {
            if (!detail::emit_unreadable(out, detail::value_where(f, k, "Enabled"), Role::both, scope, "enabled",
                                         k.win_error))
                return false;
        } else if (!detail::emit_yes_no(out, f, Role::both, scope, k, "Enabled", "enabled")) {
            return false;
        }
    }
    return any || listing_cut || out.emit(make_default(f, Role::both, std::string(kind), "enabled", kOsDefault));
}

/// The cipher suite order: the `Functions` value of the policy key (scope `policy`) or of the local
/// configuration key (scope `local`). The list is kept as written; an absent value is a default row, an
/// unusable one is `invalid_value` and one that could not be read is `unreadable` (never a default).
inline bool parse_schannel_suite_order(const FileCtx& f, std::string_view scope,
                                       const yuzu::agent::win::RegKeyValues& key, Emitter& out) {
    FileCtx where = f;
    where.path = f.path + "\\Functions";
    const auto p = detail::reg_probe(key, "Functions");
    switch (p.state) {
    case detail::RegState::unreadable:
        return detail::emit_unreadable(out, where, Role::both, std::string(scope), "cipher_suite_order", p.win_error);
    case detail::RegState::absent:
        return out.emit(make_default(where, Role::both, std::string(scope), "cipher_suite_order", kOsDefault));
    case detail::RegState::invalid:
        break;
    case detail::RegState::value:
        if (!p.value->text.empty())
            return out.emit(make_setting(where, Role::both, Origin::explicit_, 0, std::string(scope),
                                         "cipher_suite_order", p.value->text));
        break;
    }
    return out.emit(make_setting(where, Role::both, Origin::unknown, 0, std::string(scope), "cipher_suite_order",
                                 "invalid_value"));
}

// ---------------------------------------------------------------------------
// Shared key = value reading
// ---------------------------------------------------------------------------

/// The OpenSSL configuration keys that carry protocol policy (lowercase; also the crypto-policies
/// opensslcnf back-end's spelling).
inline constexpr std::array<std::string_view, 10> kOpensslKeys = {
    "minprotocol",       "maxprotocol",     "ciphersuites",       "cipherstring",     "groups",
    "signaturealgorithms", "tls.minprotocol", "tls.maxprotocol",  "dtls.minprotocol", "dtls.maxprotocol"};

namespace detail {

inline std::string_view unquote(std::string_view v) {
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"')
        return v.substr(1, v.size() - 2);
    return v;
}

/// `key = value` -> (lowercase key, value); nullopt for blank, comment (`#`, `;`) and `[section]` lines
/// and lines with no `=`.
struct Kv {
    std::string key;
    std::string_view value;
};
inline std::optional<Kv> split_kv(std::string_view line, char sep = '=') {
    line = trim(line);
    if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[')
        return std::nullopt;
    const auto eq = line.find(sep);
    if (eq == std::string_view::npos)
        return std::nullopt;
    const auto key = trim(line.substr(0, eq));
    if (key.empty())
        return std::nullopt;
    return Kv{lower_ascii(key), unquote(trim(line.substr(eq + 1)))};
}

/// One java.util.Properties line (java.security): the key ends at the first UNESCAPED `=`, `:` or whitespace, the
/// separator is that character with the whitespace around it, so `k=v`, `k = v`, `k: v` and `k v` all split.
/// A backslash escapes the next character of the key (it never ends it). nullopt for a blank line, a `#` or `!`
/// comment and a line with no key. A key with no value has an empty value. The other formats here are `=` only
/// and keep split_kv.
inline std::optional<Kv> split_java_property(std::string_view line) {
    line = trim(line);
    if (line.empty() || line[0] == '#' || line[0] == '!')
        return std::nullopt;
    std::size_t end = 0;
    while (end < line.size()) {
        const char c = line[end];
        if (c == '\\' && end + 1 < line.size()) {
            end += 2;
            continue;
        }
        if (c == '=' || c == ':' || c == ' ' || c == '\t' || c == '\f')
            break;
        ++end;
    }
    if (end == 0)
        return std::nullopt;
    auto rest = trim(line.substr(end));
    if (!rest.empty() && (rest[0] == '=' || rest[0] == ':'))
        rest = trim(rest.substr(1));
    return Kv{lower_ascii(line.substr(0, end)), rest};
}

} // namespace detail

/// A flat file of `key = value` lines (no sections): the allow-listed keys only, in file order.
inline bool parse_key_values(std::string_view text, const FileCtx& f, AllowList allow, Role role,
                             std::string_view scope, Emitter& out) {
    return for_each_line(text, [&](std::size_t no, std::string_view line) {
        const auto kv = detail::split_kv(line);
        if (!kv || !allow_listed(allow, kv->key))
            return true;
        return out.emit(make_setting(f, role, Origin::explicit_, no, std::string(scope), kv->key,
                                     std::string(kv->value)));
    });
}

// ---------------------------------------------------------------------------
// openssl.cnf
// ---------------------------------------------------------------------------

/// What one openssl.cnf parse remembers across its files: the section chain
/// `openssl_conf -> ssl_conf section -> named configurations` (a name such as `system_default`
/// points at the section holding the settings) and the section a line sits in. Only names are kept.
struct OpensslState {
    std::string current_section; ///< "" before the first header; inherited by an included file
    std::string root_section;    ///< the section `openssl_conf = ` names
    std::string ssl_section;     ///< the section `ssl_conf = ` names inside the root section
    std::map<std::string, std::string> scope_of; ///< section the ssl_conf section points at -> its name
    std::set<std::string> seen_keys;            ///< lowercase keys emitted, for the default row
    /// Names of the section headers passed while nothing named them (at most kMaxOpensslPassedSections): the
    /// chain is read in one pass, so a section whose header comes BEFORE the line that names it was skipped.
    std::set<std::string> passed_sections;
};

/// Section headers remembered as passed; beyond this the source is partial, config_over_parse_bound.
inline constexpr std::size_t kMaxOpensslPassedSections = 256;

/// Parses one openssl.cnf text (the main file or an `.include`d one) into rows. The settings are
/// emitted from the sections the `ssl_conf` chain reaches (scope `ssl_conf.<name>`). The chain is read in ONE
/// pass, so it must be defined before it is used, which is how every shipped configuration is laid out. A
/// section whose header was passed before the chain named it is not read: the source is partial with reason
/// `unsupported_layout` and gets no default row (this report does not read such a file).
inline bool parse_openssl_cnf(std::string_view text, const FileCtx& f, OpensslState& st, Emitter& out,
                              const IncludeFn& inc) {
    return for_each_logical_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        if (line[0] == '[') {
            const auto close = line.find(']');
            st.current_section = close == std::string_view::npos ? std::string{} : std::string(trim(line.substr(1, close - 1)));
            const auto& name = st.current_section;
            if (!detail::name_fits(name, out.end())) // a section name is kept in the passed set
                return false;
            const bool named = name == st.root_section || name == st.ssl_section || st.scope_of.contains(name);
            if (!name.empty() && !named && !st.passed_sections.contains(name)) {
                if (st.passed_sections.size() < kMaxOpensslPassedSections)
                    st.passed_sections.insert(name);
                else
                    out.end().partial(reason::config_over_parse_bound); // the layout check can no longer be complete
            }
            return true;
        }
        if (line.starts_with(".include")) {
            auto arg = trim(line.substr(8));
            if (!arg.empty() && arg[0] == '=')
                arg = trim(arg.substr(1));
            if (arg.empty())
                return true;
            if (!inc) { // no include function: the file is not read, and the source says so
                out.end().partial(reason::include_unsupported);
                return true;
            }
            return inc(arg, [&](std::string_view sub, std::string_view path) {
                FileCtx child = f;
                child.path = std::string(path);
                return parse_openssl_cnf(sub, child, st, out, inc);
            });
        }
        const auto kv = detail::split_kv(line);
        if (!kv)
            return true;
        const std::string cur = st.current_section;
        // A line that names a section whose header was already passed: the single pass cannot read it.
        const auto names_passed = [&] {
            if (!st.passed_sections.contains(std::string(kv->value)))
                return;
            out.end().partial(reason::unsupported_layout);
        };
        if (kv->key == "openssl_conf" && cur.empty()) {
            if (!detail::name_fits(kv->value, out.end()))
                return false;
            st.root_section = std::string(kv->value);
            names_passed();
        } else if (kv->key == "ssl_conf" && !st.root_section.empty() && cur == st.root_section) {
            if (!detail::name_fits(kv->value, out.end()))
                return false;
            st.ssl_section = std::string(kv->value);
            names_passed();
        } else if (!st.ssl_section.empty() && cur == st.ssl_section) {
            // a section name held for the rest of the source: its count and both strings are bounded
            if (!detail::name_fits(kv->value, out.end()) || !detail::name_fits(kv->key, out.end()))
                return false;
            if (st.scope_of.size() >= kMaxOpensslScopeNames && !st.scope_of.contains(std::string(kv->value))) {
                out.end().partial(reason::config_over_parse_bound);
                return false;
            }
            st.scope_of.emplace(std::string(kv->value), kv->key);
            names_passed();
        } else if (const auto at = st.scope_of.find(cur); at != st.scope_of.end() && allow_listed(kOpensslKeys, kv->key)) {
            st.seen_keys.insert(kv->key);
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no, "ssl_conf." + at->second, kv->key,
                                         std::string(kv->value)));
        }
        return true;
    });
}

/// After every file of an openssl.cnf source: a minimum protocol the configuration never sets is the
/// library's own default, said as one default row, only while the source ended complete
/// (emit_default_if_complete): a layout the single pass could not read, or an include not read, may hide the
/// setting, so no default is claimed.
inline bool finish_openssl_cnf(const FileCtx& f, const OpensslState& st, Emitter& out) {
    if (st.seen_keys.contains("minprotocol") || st.seen_keys.contains("tls.minprotocol"))
        return true;
    return emit_default_if_complete(out, f, Role::both, "ssl_conf", "minprotocol", kImplementationDefault);
}

// ---------------------------------------------------------------------------
// crypto-policies
// ---------------------------------------------------------------------------

/// `/etc/crypto-policies/config` and `state/current`: one line naming the policy and its
/// sub-policies (`DEFAULT`, `FIPS:OSPP`). `key` is `policy` or `policy_current`. An exception to the allow-list rule
/// (protocols_model.hpp): the first meaningful line is the administrator's chosen name, emitted as a Setting's value
/// and bounded by kMaxProtoValueBytes; no other line of the file reaches a row.
inline bool parse_crypto_policy_name(std::string_view text, const FileCtx& f, std::string_view key, Emitter& out) {
    bool ok = true;
    for_each_line(text, [&](std::size_t no, std::string_view line) {
        line = trim(line);
        if (line.empty() || line[0] == '#')
            return true;
        ok = out.emit(make_setting(f, Role::both, Origin::explicit_, no, "crypto_policies", std::string(key),
                                   std::string(line)));
        return false; // the first meaningful line is the policy
    });
    return ok;
}

/// The opensslcnf back-end: `key = value` lines in OpenSSL's spelling.
inline bool parse_crypto_policy_opensslcnf(std::string_view text, const FileCtx& f, Emitter& out) {
    return parse_key_values(text, f, kOpensslKeys, Role::both, "crypto_policies.opensslcnf", out);
}

inline constexpr std::array<std::string_view, 1> kNssKeys = {"config"};

/// The nss back-end: the quoted `config=` line holding the policy string, kept as written.
inline bool parse_crypto_policy_nss(std::string_view text, const FileCtx& f, Emitter& out) {
    return parse_key_values(text, f, kNssKeys, Role::both, "crypto_policies.nss", out);
}

// ---------------------------------------------------------------------------
// GnuTLS config (also the crypto-policies gnutls back-end)
// ---------------------------------------------------------------------------

/// `[overrides]` keys of GnuTLS's configuration that carry protocol or algorithm policy.
inline constexpr std::array<std::string_view, 12> kGnutlsOverrideKeys = {
    "secure-sig",      "insecure-sig",       "secure-hash",      "insecure-hash",
    "enabled-version", "disabled-version",   "tls-disabled-cipher", "tls-disabled-mac",
    "tls-disabled-group", "tls-disabled-sig", "min-verification-profile", "tls-disabled-kx"};

/// `[priorities]` keeps every named priority string; `[overrides]` only the allow-listed keys. The `[priorities]` keys
/// are the second exception to the allow-list rule (protocols_model.hpp): administrator-chosen names, emitted as a
/// Setting's key and value and bounded by kMaxProtoValueBytes; no other section reaches a row.
inline bool parse_gnutls_config(std::string_view text, const FileCtx& f, std::string_view scope_prefix,
                                Emitter& out) {
    std::string section;
    return for_each_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        if (line[0] == '[') {
            const auto close = line.find(']');
            section = close == std::string_view::npos ? std::string{} : lower_ascii(trim(line.substr(1, close - 1)));
            return true;
        }
        const auto eq = line.find('=');
        if (eq == std::string_view::npos)
            return true;
        const auto key = lower_ascii(trim(line.substr(0, eq)));
        const auto value = trim(line.substr(eq + 1));
        if (section == "priorities" && !key.empty())
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no,
                                         std::string(scope_prefix) + ".priorities", key, std::string(value)));
        if (section == "overrides" && allow_listed(kGnutlsOverrideKeys, key))
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no,
                                         std::string(scope_prefix) + ".overrides", key, std::string(value)));
        return true;
    });
}

// ---------------------------------------------------------------------------
// java.security (also the crypto-policies java back-end)
// ---------------------------------------------------------------------------

inline constexpr std::array<std::string_view, 4> kJavaKeys = {
    "jdk.tls.disabledalgorithms", "jdk.tls.legacyalgorithms", "jdk.certpath.disabledalgorithms",
    "jdk.jar.disabledalgorithms"};

/// Whether a java.security text is the whole configuration (`file`) or one fragment of it (`fragment`, a
/// crypto-policies back-end): only a whole file can say the key was never set.
enum class JavaSource { file, fragment };

/// A Java properties file with line continuations: the allow-listed keys with the continuation
/// joined (the key is emitted in its documented lowercase spelling), a comment line never continued. A whole
/// file that never sets jdk.tls.disabledAlgorithms gets one default row while the source ended complete
/// (emit_default_if_complete); a fragment never does. An `include` line is not followed: it ends the source
/// partial with include_unsupported, and no default follows.
inline bool parse_java_security(std::string_view text, const FileCtx& f, Emitter& out, JavaSource which = JavaSource::file) {
    bool saw_tls = false;
    const bool ok = for_each_logical_line(text, [&](std::size_t no, std::string_view raw) {
        const auto first = trim(raw);
        if (first.starts_with("include") && (first.size() == 7 || first[7] == ' ' || first[7] == '\t' || first[7] == '=')) {
            out.end().partial(reason::include_unsupported); // an `include` line, which no parser follows
            return true;
        }
        const auto kv = detail::split_java_property(raw);
        if (!kv || !allow_listed(kJavaKeys, kv->key))
            return true;
        if (kv->key == "jdk.tls.disabledalgorithms")
            saw_tls = true;
        return out.emit(make_setting(f, Role::both, Origin::explicit_, no, "java.security", kv->key,
                                     std::string(kv->value)));
    }, LogicalComments::standalone);
    if (!ok)
        return false;
    if (!saw_tls && which == JavaSource::file)
        return emit_default_if_complete(out, f, Role::both, "java.security", "jdk.tls.disabledalgorithms",
                                        kImplementationDefault);
    return true;
}

} // namespace yuzu::certificates_protocols
