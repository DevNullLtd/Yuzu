// pipe_rows.hpp -- escape-aware splitting of the `|`-separated rows a plugin answers with.
//
// A plugin writes a literal '|' inside a free-text field as `\|`
// (inventory_status_row.hpp, sanitize_status_field). Pure and header-only.
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::shared {

/// Find the next unescaped '|' at/after `pos`. Returns npos if none.
[[nodiscard]] inline std::size_t find_unescaped_pipe(std::string_view s, std::size_t pos) {
    while (pos < s.size()) {
        const std::size_t p = s.find('|', pos);
        if (p == std::string_view::npos)
            return std::string_view::npos;
        if (p > 0 && s[p - 1] == '\\') {
            pos = p + 1;
            continue;
        }
        return p;
    }
    return std::string_view::npos;
}

/// Remove backslash-escaping from pipe characters: "foo\|bar" -> "foo|bar".
[[nodiscard]] inline std::string unescape_pipes(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size() && s[i + 1] == '|')
            continue;
        out += s[i];
    }
    return out;
}

/// Split `line` on UNESCAPED '|' into at most `max_tokens` pieces. Tokens are returned raw (still
/// escaped): the caller unescapes the fields that may carry a literal pipe.
[[nodiscard]] inline std::vector<std::string_view> split_pipe(std::string_view line,
                                                              std::size_t max_tokens) {
    std::vector<std::string_view> tok;
    std::size_t fp = 0;
    while (tok.size() < max_tokens) {
        const std::size_t bar = find_unescaped_pipe(line, fp);
        if (bar == std::string_view::npos) {
            tok.push_back(line.substr(fp));
            break;
        }
        tok.push_back(line.substr(fp, bar - fp));
        fp = bar + 1;
    }
    return tok;
}

} // namespace yuzu::shared
