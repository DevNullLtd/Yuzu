#pragma once

// protocols_parsers_ssh.hpp -- pure parser for sshd_config and ssh_config (and the crypto-policies
// openssh and opensshserver back-ends, which are the same syntax): the algorithm lists, with Match
// and Host scopes, first value wins as OpenSSH does, and the references to certificate-like files.
// It runs on the shared lexer (agents/shared/sshd_config_lex.hpp); no second lexer.
//
// Algorithm lists keep their `+`, `-` and `^` prefixes as written. `trustedusercakeys`,
// `hostcertificate` and `hostkey` are references only: they name OpenSSH-format files (never an
// X.509 certificate), so each is a binding whose resolve is `unsupported_ref` and no file is opened;
// `hostkey` names a private key: its path appears as a reference and the file is never opened. Every other
// line is dropped unparsed.

#include "protocols_model.hpp"

#include <sshd_config_lex.hpp>

#include <array>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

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
    /// `global`, `match:<n>` or `host:<n>`, n the block's ordinal among the source's Match and Host blocks,
    /// counted across every included file (a line number restarts in each file, and the criteria or patterns
    /// are never kept: a `Match exec` line is a command, a `Match User` line names an account).
    std::string scope = "global";
    std::size_t blocks_opened = 0;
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
/// its scope wins; a later one is skipped, as OpenSSH ignores it. A Match or Host in an included file ends
/// at the end of that file: the includer's scope, and the keys it has set in it (including those the included
/// file set before its own first block), are what the includer's next line sees (OpenSSH servconf.c saves the
/// active state before an Include and restores it after each included file; readconf.c does the same).
inline bool parse_ssh_config(std::string_view text, const FileCtx& f, SshState& st, Emitter& out, const IncludeFn& inc) {
    const Role role = st.dialect == SshDialect::server ? Role::server : Role::client;
    std::optional<std::pair<std::string, std::set<std::string>>> includer; // set at this file's first Match or Host
    const bool ok = for_each_line(text, [&](std::size_t no, std::string_view raw) {
        bool bad = false;
        const auto line = yuzu::shared::sshd_lex::split_sshd_line(raw, bad);
        if (bad)
            out.end().partial(reason::malformed_config);
        if (!line)
            return true;
        const auto& kw = line->keyword;
        const auto& args = line->args;
        if (kw == "match" || kw == "host") {
            if (!includer)
                includer.emplace(st.scope, st.seen_scope);
            st.scope = (kw == "match" ? "match:" : "host:") + std::to_string(++st.blocks_opened);
            st.seen_scope.clear();
            return true;
        }
        if (kw == "include") {
            if (!inc) { // no include function: the file is not read, and the source says so
                out.end().partial(reason::include_unsupported);
                return true;
            }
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
    if (includer) { // this file's blocks end with it
        st.scope = std::move(includer->first);
        st.seen_scope = std::move(includer->second);
    }
    return ok;
}

/// After every file of an ssh source: each main algorithm list the global scope never set is the
/// implementation's own default, said as one default row (never a guessed list), while the source ended
/// complete (emit_default_if_complete).
inline bool finish_ssh_config(const FileCtx& f, const SshState& st, Emitter& out) {
    const Role role = st.dialect == SshDialect::server ? Role::server : Role::client;
    for (const auto key : kSshDefaultedKeys)
        if (!st.seen_global.contains(std::string(key)) &&
            !emit_default_if_complete(out, f, role, "global", std::string(key), kImplementationDefault))
            return false;
    return true;
}

} // namespace yuzu::certificates_protocols
