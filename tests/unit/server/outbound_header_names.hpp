#pragma once

// The override and hop header names the registry reserves since registry version 4, written out
// once so the registry, validator, renderer and injector tests walk one list.

#include <array>
#include <cstddef>
#include <string>
#include <string_view>

namespace yuzu::test {

/// Seven exact names and seven of the X-Forwarded- prefix.
inline constexpr std::array<std::string_view, 14> kOverrideAndHopHeaders{"X-HTTP-Method",
                                                                         "X-Method-Override",
                                                                         "X-Original-URL",
                                                                         "X-Rewrite-URL",
                                                                         "X-Original-Host",
                                                                         "X-Real-IP",
                                                                         "Proxy",
                                                                         "X-Forwarded-For",
                                                                         "X-Forwarded-Host",
                                                                         "X-Forwarded-Server",
                                                                         "X-Forwarded-Proto",
                                                                         "X-Forwarded-Port",
                                                                         "X-Forwarded-Ssl",
                                                                         "X-Forwarded-Prefix"};

/// `name` with every ASCII letter in lower (`upper` false) or upper case.
inline std::string header_in_case(std::string_view name, bool upper) {
    std::string out{name};
    for (auto& c : out) {
        if (upper && c >= 'a' && c <= 'z')
            c = static_cast<char>(c - ('a' - 'A'));
        else if (!upper && c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

/// Names of letters, digits and `-` are the only ones a request may use; each of these holds
/// another token byte.
inline constexpr std::array<std::string_view, 6> kNonAlnumHeaderNames{
    "X.Api.Key", "X.Forwarded.Host", "a!b", "X~Key", "X+Key", "X*Key"};

} // namespace yuzu::test
