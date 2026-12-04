#pragma once

// protocols_parsers_ssh.hpp -- pure parser for sshd_config and ssh_config (and the crypto-policies
// openssh and opensshserver back-ends, which are the same syntax): the algorithm lists, with Match
// and Host scopes, first value wins as OpenSSH does, and the references to certificate-like files.
// It runs on the shared lexer (agents/shared/sshd_config_lex.hpp); no second lexer.
//
// Algorithm lists keep their `+`, `-` and `^` prefixes as written. `trustedusercakeys`,
// `hostcertificate` and `hostkey` are references only: they name OpenSSH-format files (never an
// X.509 certificate), so each is a binding whose resolve is `unsupported_ref` and no file is opened;
// `hostkey` is a private key path and is never read. Every other line is dropped unparsed.

#include "protocols_model.hpp"

#include <sshd_config_lex.hpp>

#include <array>
#include <set>
#include <string>
#include <string_view>

namespace yuzu::certificates_protocols {

inline constexpr std::array<std::string_view, 7> kSshAlgorithmKeys = {
    "ciphers",          "kexalgorithms",       "macs",
    "hostkeyalgorithms", "casignaturealgorithms", "pubkeyacceptedalgorithms",
    "hostbasedacceptedalgorithms"};

/// References that repeat (every occurrence counts, none is first-wins).
inline constexpr std::array<std::string_view, 3> kSshReferenceKeys = {"trustedusercakeys", "hostcertificate", "hostkey"};

/// The keys a default row says nothing was set for.
inline constexpr std::array<std::string_view, 3> kSshDefaultedKeys = {"ciphers", "kexalgorithms", "macs"};

enum class SshDialect { server, client };

struct SshState {
    SshDialect dialect = SshDialect::server;
    std::string scope = "global";     ///< `global`, `match:<criteria>` or `host:<patterns>`
    std::set<std::string> seen_global; ///< keys set at global scope: the first value wins
    std::set<std::string> seen_scope;  ///< keys set in the current Match or Host block
};

namespace detail {

[[nodiscard]] inline std::string ssh_key(std::string_view keyword) {
    if (keyword == "pubkeyacceptedkeytypes")
        return "pubkeyacceptedalgorithms"; // the old alias shares the slot, as in OpenSSH
    if (keyword == "hostbasedacceptedkeytypes")
        return "hostbasedacceptedalgorithms";
    return std::string(keyword);
}

} // namespace detail

/// One sshd_config or ssh_config text (the main file or an Include). The first value of a keyword in
/// its scope wins; a later one is skipped, as OpenSSH ignores it.
inline bool parse_ssh_config(std::string_view text, const FileCtx& f, SshState& st, Emitter& out, const IncludeFn& inc) {
    const Role role = st.dialect == SshDialect::server ? Role::server : Role::client;
    return for_each_line(text, [&](std::size_t no, std::string_view raw) {
        bool bad = false;
        const auto line = yuzu::shared::sshd_lex::split_sshd_line(raw, bad);
        if (bad)
            out.end().partial(reason::malformed_config);
        if (!line)
            return true;
        const auto& kw = line->keyword;
        const auto& args = line->args;
        if (kw == "match" || kw == "host") {
            st.scope.clear();
            st.scope = (kw == "match" ? "match:" : "host:");
            for (std::size_t i = 0; i < args.size(); ++i)
                st.scope += (i ? " " : "") + args[i];
            st.seen_scope.clear();
            return true;
        }
        if (kw == "include") {
            if (!inc)
                return true;
            for (const auto& pattern : args)
                if (!inc(pattern, [&](std::string_view sub, std::string_view path) {
                        FileCtx child = f;
                        child.path = std::string(path);
                        return parse_ssh_config(sub, child, st, out, inc);
                    }))
                    return false;
            return true;
        }
        if (args.empty())
            return true;
        const auto key = detail::ssh_key(kw);
        if (allow_listed(kSshReferenceKeys, key)) {
            if (key == "trustedusercakeys" && lower_ascii(args[0]) == "none")
                return true;
            auto b = make_binding(f, role, no, st.scope, "-", RefKind::path, args[0],
                                  key == "trustedusercakeys" ? Use::trust_anchor : Use::presented);
            b.resolve = Resolve::unsupported_ref;
            return out.emit(std::move(b));
        }
        if (!allow_listed(kSshAlgorithmKeys, key))
            return true;
        auto& seen = st.scope == "global" ? st.seen_global : st.seen_scope;
        if (!seen.insert(key).second)
            return true;
        return out.emit(make_setting(f, role, Origin::explicit_, no, st.scope, key, detail::join_args(args)));
    });
}

/// After every file of an ssh source: each main algorithm list the global scope never set is the
/// implementation's own default, said as one default row (never a guessed list).
inline bool finish_ssh_config(const FileCtx& f, const SshState& st, Emitter& out) {
    const Role role = st.dialect == SshDialect::server ? Role::server : Role::client;
    for (const auto key : kSshDefaultedKeys)
        if (!st.seen_global.contains(std::string(key)) &&
            !out.emit(make_default(f, role, "global", std::string(key), kImplementationDefault)))
            return false;
    return true;
}

} // namespace yuzu::certificates_protocols
