/**
 * imprint_find.hpp -- the pure core of `imprint.find` (ADR-3019 D7, D11-D13): the request, and the answer built
 * from a snapshot of the store. No I/O, no log call and no filesystem call: the plugin's shell reads the store
 * and writes the rows, and the unit tests feed this code snapshots.
 *
 * A lookup's digests are the query. They are never logged, never echoed and never stored (the server erases the
 * parameter from every record), so a refusal names a closed token and nothing of the request.
 */
#pragma once

#include "imprint_db.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

namespace yuzu::imprint {

/// Digests one request may name (4,096 characters of hex, the definition's maxLength).
inline constexpr std::size_t kMaxDigests = 64;
/// Characters of one digest's hex.
inline constexpr std::size_t kDigestChars = 2 * std::tuple_size_v<Sha256Digest>;

/// Why a request is refused: one closed token, never a word of the request.
enum class FindFault : std::uint8_t { no_digests, bad_digests, too_many_digests };

[[nodiscard]] constexpr const char* to_string(FindFault f) noexcept {
    switch (f) {
    case FindFault::no_digests:
        return "no_digests";
    case FindFault::bad_digests:
        return "bad_digests";
    case FindFault::too_many_digests:
        return "too_many_digests";
    }
    return "bad_digests";
}

/// What one request asks.
struct FindRequest {
    std::vector<Sha256Digest> digests; ///< 1..kMaxDigests, in request order, each once
};

/// The digests of `text`: concatenated SHA-256 hex, no separator, either case. Every character is checked as hex
/// before anything is decoded; a repeated digest is read once.
[[nodiscard]] inline std::expected<FindRequest, FindFault> parse_find_request(std::string_view text) {
    if (text.empty())
        return std::unexpected(FindFault::no_digests);
    if (text.size() % kDigestChars != 0)
        return std::unexpected(FindFault::bad_digests);
    if (text.size() / kDigestChars > kMaxDigests)
        return std::unexpected(FindFault::too_many_digests);
    std::string lower;
    lower.reserve(text.size());
    for (const char c : text) {
        if (c >= 'A' && c <= 'F')
            lower += static_cast<char>(c - 'A' + 'a');
        else if ((c >= 'a' && c <= 'f') || (c >= '0' && c <= '9'))
            lower += c;
        else
            return std::unexpected(FindFault::bad_digests);
    }
    FindRequest request;
    for (std::size_t at = 0; at < lower.size(); at += kDigestChars) {
        const auto digest = digest_of_hex(lower.substr(at, kDigestChars));
        if (!digest)
            return std::unexpected(FindFault::bad_digests); // unreachable: the length is a multiple
        if (std::ranges::find(request.digests, *digest) == request.digests.end())
            request.digests.push_back(*digest);
    }
    return request;
}

} // namespace yuzu::imprint
