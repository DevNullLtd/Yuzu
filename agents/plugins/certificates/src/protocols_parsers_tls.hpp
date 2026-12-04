#pragma once

// protocols_parsers_tls.hpp -- pure parsers for the OS-level TLS configuration sources: the SCHANNEL
// registry values, openssl.cnf (with `.include`), the crypto-policies back-ends that carry TLS
// settings (opensslcnf, gnutls, nss, java), the GnuTLS config and java.security. Strings in, rows out
// through the Emitter; no I/O, no retained row list. Every parser copies only the keys of its
// constexpr allow-list and drops every other line unparsed.
//
// The formats come from the vendors' documentation (README source table: each source is marked
// verified or unverified once proved on a lab host); an approximation of a grammar emits what it
// cannot evaluate as written with origin explicit.

#include "protocols_model.hpp"

#include <yuzu/agent/win_registry_read.hpp>

#include <array>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>

namespace yuzu::certificates_protocols {

// ---------------------------------------------------------------------------
// SCHANNEL (Windows registry)
// ---------------------------------------------------------------------------

namespace detail {

inline constexpr std::uint32_t kRegDword = 4;
inline constexpr std::uint32_t kRegQword = 11;

/// A DWORD/QWORD value read cleanly: its number; nullopt when absent. `bad` is set when the value
/// exists but is not a number (wrong type or an error), which is reported, never read as absent.
inline std::optional<std::uint64_t> reg_number(const yuzu::agent::win::RegKeyValues& k, std::string_view name,
                                               bool& bad) {
    bad = false;
    for (const auto& v : k.values) {
        if (v.name != name)
            continue;
        if (!v.present)
            return std::nullopt;
        if (v.win_error != 0 || (v.type != kRegDword && v.type != kRegQword)) {
            bad = true;
            return std::nullopt;
        }
        return v.number;
    }
    return std::nullopt;
}

/// One `<key>` row from a DWORD that means yes (non-zero) or no (zero).
[[nodiscard]] inline bool emit_yes_no(Emitter& out, const FileCtx& f, Role role, const std::string& scope,
                                      const yuzu::agent::win::RegKeyValues& k, std::string_view value_name,
                                      std::string_view key) {
    bool bad = false;
    const auto n = reg_number(k, value_name, bad);
    FileCtx where = f;
    where.path = f.path + (k.child.empty() ? "" : "\\" + k.child) + "\\" + std::string(value_name);
    if (bad)
        return out.emit(make_setting(where, role, Origin::unknown, 0, scope, std::string(key), "invalid_type"));
    if (!n)
        return out.emit(make_default(where, role, scope, std::string(key), kOsDefault));
    return out.emit(make_setting(where, role, Origin::explicit_, 0, scope, std::string(key), *n == 0 ? "no" : "yes"));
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
/// 0 (off), 1 or 0xFFFFFFFF (on); a protocol key or value that is absent gives origin default and
/// claims nothing. `f.path` is the protocol key's registry path.
inline bool parse_schannel_protocol(const FileCtx& f, std::string_view protocol,
                                    std::span<const yuzu::agent::win::RegKeyValues> children, Emitter& out) {
    const std::string scope = "protocol=" + std::string(protocol);
    bool any = false;
    for (const auto& k : children) {
        const auto role = detail::schannel_role(k.child);
        if (!role)
            continue;
        any = true;
        if (!detail::emit_yes_no(out, f, *role, scope, k, "Enabled", "enabled") ||
            !detail::emit_yes_no(out, f, *role, scope, k, "DisabledByDefault", "disabled_by_default"))
            return false;
    }
    if (!any)
        return out.emit(make_default(f, Role::both, scope, "enabled", kOsDefault));
    return true;
}

/// SCHANNEL Ciphers, Hashes or KeyExchangeAlgorithms: each child is one algorithm with an Enabled
/// value. `kind` is `cipher`, `hash` or `kex`.
inline bool parse_schannel_algorithms(const FileCtx& f, std::string_view kind,
                                      std::span<const yuzu::agent::win::RegKeyValues> children, Emitter& out) {
    for (const auto& k : children)
        if (!detail::emit_yes_no(out, f, Role::both, std::string(kind) + "=" + k.child, k, "Enabled", "enabled"))
            return false;
    return true;
}

/// The cipher suite order: the `Functions` value of the policy key (scope `policy`) or of the local
/// configuration key (scope `local`). The list is kept as written; an absent value is a default row.
inline bool parse_schannel_suite_order(const FileCtx& f, std::string_view scope,
                                       const yuzu::agent::win::RegKeyValues& key, Emitter& out) {
    FileCtx where = f;
    where.path = f.path + "\\Functions";
    for (const auto& v : key.values) {
        if (v.name != "Functions" || !v.present)
            continue;
        if (v.win_error != 0 || v.text.empty())
            return out.emit(make_setting(where, Role::both, Origin::unknown, 0, std::string(scope),
                                         "cipher_suite_order", "invalid_value"));
        return out.emit(make_setting(where, Role::both, Origin::explicit_, 0, std::string(scope),
                                     "cipher_suite_order", v.text));
    }
    return out.emit(make_default(where, Role::both, std::string(scope), "cipher_suite_order", kOsDefault));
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
    int depth = 0;
};

/// Parses one openssl.cnf text (the main file or an `.include`d one) into rows. The settings are
/// emitted from the sections the `ssl_conf` chain reaches (scope `ssl_conf.<name>`); the chain must be
/// defined before it is used, which is how every shipped configuration is laid out (README).
inline bool parse_openssl_cnf(std::string_view text, const FileCtx& f, OpensslState& st, Emitter& out,
                              const IncludeFn& inc) {
    return for_each_logical_line(text, [&](std::size_t no, std::string_view raw) {
        const auto line = trim(raw);
        if (line.empty() || line[0] == '#')
            return true;
        if (line[0] == '[') {
            const auto close = line.find(']');
            st.current_section = close == std::string_view::npos ? std::string{} : std::string(trim(line.substr(1, close - 1)));
            return true;
        }
        if (line.starts_with(".include")) {
            auto arg = trim(line.substr(8));
            if (!arg.empty() && arg[0] == '=')
                arg = trim(arg.substr(1));
            if (arg.empty() || !inc)
                return true;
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
        if (kv->key == "openssl_conf" && cur.empty()) {
            st.root_section = std::string(kv->value);
        } else if (kv->key == "ssl_conf" && !st.root_section.empty() && cur == st.root_section) {
            st.ssl_section = std::string(kv->value);
        } else if (!st.ssl_section.empty() && cur == st.ssl_section) {
            st.scope_of.emplace(std::string(kv->value), kv->key);
        } else if (const auto at = st.scope_of.find(cur); at != st.scope_of.end() && allow_listed(kOpensslKeys, kv->key)) {
            st.seen_keys.insert(kv->key);
            return out.emit(make_setting(f, Role::both, Origin::explicit_, no, "ssl_conf." + at->second, kv->key,
                                         std::string(kv->value)));
        }
        return true;
    });
}

/// After every file of an openssl.cnf source: a minimum protocol the configuration never sets is the
/// library's own default, said as one default row.
inline bool finish_openssl_cnf(const FileCtx& f, const OpensslState& st, Emitter& out) {
    if (st.seen_keys.contains("minprotocol") || st.seen_keys.contains("tls.minprotocol"))
        return true;
    return out.emit(make_default(f, Role::both, "ssl_conf", "minprotocol", kImplementationDefault));
}

// ---------------------------------------------------------------------------
// crypto-policies
// ---------------------------------------------------------------------------

/// `/etc/crypto-policies/config` and `state/current`: one line naming the policy and its
/// sub-policies (`DEFAULT`, `FIPS:OSPP`). `key` is `policy` or `policy_current`.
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

/// `[priorities]` keeps every named priority string; `[overrides]` only the allow-listed keys.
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

/// A Java properties file with line continuations: the allow-listed keys with the continuation
/// joined (the key is emitted in its documented lowercase spelling). A file that never sets
/// jdk.tls.disabledAlgorithms gets one default row. `include` lines are not followed (README).
inline bool parse_java_security(std::string_view text, const FileCtx& f, Emitter& out) {
    bool saw_tls = false;
    const bool ok = for_each_logical_line(text, [&](std::size_t no, std::string_view raw) {
        const auto kv = detail::split_kv(raw);
        if (!kv || !allow_listed(kJavaKeys, kv->key))
            return true;
        if (kv->key == "jdk.tls.disabledalgorithms")
            saw_tls = true;
        return out.emit(make_setting(f, Role::both, Origin::explicit_, no, "java.security", kv->key,
                                     std::string(kv->value)));
    });
    if (!ok)
        return false;
    if (!saw_tls)
        return out.emit(make_default(f, Role::both, "java.security", "jdk.tls.disabledalgorithms",
                                     kImplementationDefault));
    return true;
}

} // namespace yuzu::certificates_protocols
