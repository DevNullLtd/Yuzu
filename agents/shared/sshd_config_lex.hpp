#pragma once

// sshd_config_lex.hpp -- the OpenSSH configuration lexer and Include pattern expansion, shared by
// every plugin that reads sshd_config or ssh_config (remote_access_audit, certificates). Header-only,
// portable, no I/O. Hoisted from remote_access_audit_config_parsers.hpp, which keeps its names by
// using-declarations; the lexer is as it was there, and Include expansion takes an explicit IncludeContext.
//
// Semantics verified against OpenSSH master: servconf.c process_server_config_line_depth,
// misc.c strdelim_internal/argv_split.

#include <cctype>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace yuzu::shared::sshd_lex {

namespace detail {
inline std::string lower(std::string_view s) {
    std::string out(s);
    for (auto& c : out)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

/// misc.h WHITESPACE: " \t\r\n".
inline bool is_wsp(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

inline std::size_t skip_wsp(std::string_view s, std::size_t at) {
    while (at < s.size() && is_wsp(s[at]))
        ++at;
    return at;
}

/// misc.c strdelim_internal(split_equals=1). `cur` is the cursor into the line (nullopt ==
/// the C NULL). Splits the next token on whitespace or ONE '=' and returns it; a '"' in the
/// scan is dropped and the token runs to the matching quote (no match -> nullopt, the C NULL).
inline std::optional<std::string> strdelim(std::optional<std::string>& cur) {
    if (!cur)
        return std::nullopt;
    std::string s = std::move(*cur);
    const auto p = s.find_first_of(" \t\r\n\"=");
    if (p == std::string::npos) {
        cur.reset();
        return s;
    }
    if (s[p] == '"') {
        s.erase(p, 1);
        const auto q = s.find('"', p);
        if (q == std::string::npos) {
            cur.reset();
            return std::nullopt;
        }
        std::string tok = s.substr(0, q);
        cur = s.substr(skip_wsp(s, q + 1));
        return tok;
    }
    const bool wspace = s[p] == '=';
    std::string tok = s.substr(0, p);
    std::size_t r = skip_wsp(s, p + 1);
    if (r < s.size() && s[r] == '=' && !wspace)
        r = skip_wsp(s, r + 1);
    cur = s.substr(r);
    return tok;
}

} // namespace detail

/// misc.c argv_split(s, terminate_on_comment). Quotes ' and " group, a backslash escapes
/// ' " \ and (outside quotes) a space, anything else after a backslash is literal, '#' at the
/// START of a token ends the line. nullopt == an unterminated quote.
inline std::optional<std::vector<std::string>> argv_split(std::string_view s, bool terminate_on_comment) {
    std::vector<std::string> argv;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == ' ' || s[i] == '\t')
            continue;
        if (terminate_on_comment && s[i] == '#')
            break;
        char quote = 0;
        std::string arg;
        for (; i < s.size(); ++i) {
            if (s[i] == '\\') {
                const char nx = i + 1 < s.size() ? s[i + 1] : '\0';
                if (nx == '\'' || nx == '"' || nx == '\\' || (quote == 0 && nx == ' ')) {
                    ++i;
                    arg += s[i];
                } else {
                    arg += s[i];
                }
            } else if (quote == 0 && (s[i] == ' ' || s[i] == '\t')) {
                break;
            } else if (quote == 0 && (s[i] == '"' || s[i] == '\'')) {
                quote = s[i];
            } else if (quote != 0 && s[i] == quote) {
                quote = 0;
            } else {
                arg += s[i];
            }
        }
        argv.push_back(std::move(arg));
        if (i >= s.size()) {
            if (quote != 0)
                return std::nullopt;
            break;
        }
    }
    return argv;
}

/// One configuration line -> lowercase keyword and arguments. `invalid_quotes` is set when the
/// ARGUMENTS hold an unterminated quote (sshd rejects the line; we skip it and say so).
/// An empty/comment line, a keyword with an unmatched quote or no argument -> nullopt.
struct SshdLine {
    std::string keyword; ///< lowercased
    std::vector<std::string> args;
};

inline std::optional<SshdLine> split_sshd_line(std::string_view raw, bool& invalid_quotes) {
    // load_server_config strips leading " \t\r"; process_server_config_line strips trailing
    // whitespace and form feeds.
    std::size_t b = 0;
    while (b < raw.size() && (raw[b] == ' ' || raw[b] == '\t' || raw[b] == '\r'))
        ++b;
    std::size_t e = raw.size();
    while (e > b && (detail::is_wsp(raw[e - 1]) || raw[e - 1] == '\f'))
        --e;
    if (e == b)
        return std::nullopt;
    std::optional<std::string> cur{std::string(raw.substr(b, e - b))};
    auto kw = detail::strdelim(cur);
    if (!kw)
        return std::nullopt;
    if (kw->empty())
        kw = detail::strdelim(cur);
    if (!kw || kw->empty() || (*kw)[0] == '#')
        return std::nullopt;
    if (!cur || cur->empty())
        return std::nullopt; // "no argument after keyword"
    auto args = argv_split(*cur, true);
    if (!args) {
        invalid_quotes = true;
        return std::nullopt;
    }
    return SshdLine{detail::lower(*kw), std::move(*args)};
}

struct IncludeSpec {
    enum class Kind { single, glob, unsupported };
    Kind kind = Kind::unsupported;
    std::string path; ///< single: the file path
    std::string dir;  ///< the directory (glob: the one listed; single: the file's parent)
    std::string leaf; ///< glob: the fnmatch pattern for the entry name; single: the file name
};

/// Where a relative Include argument resolves and how a path is spelled on this OS.
/// `base_dir` is the directory OpenSSH prefixes (Linux `/etc/ssh/`, macOS `/private/etc/ssh/`,
/// Windows the ProgramData ssh directory, resolved by the shell). With `windows_paths` a backslash
/// is a separator (normalised to `/` before the split), a drive-letter form is absolute and there
/// is no backslash escape.
struct IncludeContext {
    std::string base_dir;
    bool windows_paths = false;
};

/// servconf.c prefixes an Include argument that does not start with '/' or '~' with SSHDIR
/// (ctx.base_dir). `~` forms need a passwd lookup and are unsupported, as is a wildcard in any
/// directory component or, without ctx.windows_paths, a backslash escape (glob(3) semantics beyond
/// a leaf fnmatch). With ctx.windows_paths a drive-relative form (`C:x`) is unsupported too.
inline IncludeSpec expand_include_pattern(std::string_view arg, const IncludeContext& ctx) {
    IncludeSpec out;
    if (arg.empty() || arg[0] == '~')
        return out;
    std::string a(arg);
    std::string base = ctx.base_dir;
    if (ctx.windows_paths) {
        for (auto& c : a)
            if (c == '\\')
                c = '/';
        for (auto& c : base)
            if (c == '\\')
                c = '/';
    } else if (a.find('\\') != std::string::npos) {
        return out;
    }
    const bool drive = ctx.windows_paths && a.size() >= 2 && a[1] == ':' &&
                       std::isalpha(static_cast<unsigned char>(a[0])) != 0;
    if (drive && (a.size() < 3 || a[2] != '/'))
        return out;
    if (!base.empty() && base.back() != '/')
        base += '/';
    std::string full = (a[0] == '/' || drive) ? a : base + a;
    const auto slash = full.rfind('/');
    if (slash == std::string::npos)
        return out;
    const bool drive_root = ctx.windows_paths && slash == 2 && full.size() > 2 && full[1] == ':';
    std::string dir = full.substr(0, (slash == 0 || drive_root) ? slash + 1 : slash);
    std::string leaf = full.substr(slash + 1);
    const auto wild = [](std::string_view s) { return s.find_first_of("*?[") != std::string_view::npos; };
    if (wild(dir) || leaf.empty())
        return out;
    if (wild(leaf)) {
        out.kind = IncludeSpec::Kind::glob;
        out.dir = std::move(dir);
        out.leaf = std::move(leaf);
        return out;
    }
    out.kind = IncludeSpec::Kind::single;
    out.dir = std::move(dir);
    out.leaf = std::move(leaf);
    out.path = std::move(full);
    return out;
}

} // namespace yuzu::shared::sshd_lex
