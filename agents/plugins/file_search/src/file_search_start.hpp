/**
 * file_search_start.hpp -- the start token: a refused or failed first step of an approved search answers a
 * one-use token that runs the same search again under the same approval. Pure: the standard library,
 * sealed_token.hpp and the search types; no OS, no clock.
 *
 * WHY. The server spends the approval before the device answers, and a busy or failed first step answers
 * no resume cursor, so the caller would need a new approval to try again. The server adds the reserved
 * parameter `approval_binding` (a digest of the approval id and the approved principal) to a first step it
 * dispatches under an approval. Only the device can say that a first step failed, so the device answers
 * the start token for it.
 *
 * THE TOKEN `fss1.<sealed body>.<mac>` is sealed_token::seal over the body
 *   <failed>.<serial>.<32 hex query hash>.<64 hex binding>
 * under the per-process cursor key and its own label: it opens only on this agent process, for this query
 * and this binding. `failed` is the number of failed first steps already spent (0 to 2); `serial` names the
 * one token the ledger holds for the binding.
 */
#pragma once

#include <file_search_cursor.hpp>
#include <sealed_token.hpp>

#include "file_search_volumes.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>

namespace yuzu::file_search {

inline constexpr std::string_view kStartTokenPrefix = "fss1";
inline constexpr std::string_view kStartSealLabel = "yuzu.file_search.start.seal";

/// The failed first steps one approval is given on this device, the first included.
inline constexpr unsigned kMaxFailedFirstSteps = 3;

/// The longest start token decoded: the body is at most 120 bytes, so a token is under 200.
inline constexpr std::size_t kMaxStartTokenBytes = 256;

/// A binding as the server sends it: exactly 64 lowercase hex. Anything else reads as no binding.
[[nodiscard]] inline bool valid_approval_binding(std::string_view binding) noexcept {
    return detail::is_lower_hex(binding, 64);
}

struct StartToken {
    unsigned failed{0};
    std::uint64_t serial{0};
    bool operator==(const StartToken&) const = default;
};

namespace start_detail {

[[nodiscard]] inline std::string hash_hex(const fsr::QueryHash& h) {
    constexpr std::string_view kDigits = "0123456789abcdef";
    std::string out;
    for (const std::uint8_t byte : h) {
        out += kDigits[byte >> 4];
        out += kDigits[byte & 0xf];
    }
    return out;
}

template <class T> [[nodiscard]] std::optional<T> parse_decimal(std::string_view s) {
    T value{};
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
    if (ec != std::errc{} || end != s.data() + s.size())
        return std::nullopt;
    return value;
}

} // namespace start_detail

/// The sealed token, or empty when the key is unset, the binding is malformed, the serial is 0 or
/// `failed` has reached kMaxFailedFirstSteps.
[[nodiscard]] inline std::string encode_start_token(const StartToken& t, const fsr::QueryHash& qh,
                                                    std::string_view binding, const CursorKey& key) {
    if (t.serial == 0 || t.failed >= kMaxFailedFirstSteps || !valid_approval_binding(binding))
        return {};
    return yuzu::shared::sealed_token::seal(kStartTokenPrefix, kStartSealLabel,
                                            std::to_string(t.failed) + "." + std::to_string(t.serial) + "." +
                                                start_detail::hash_hex(qh) + "." + std::string(binding),
                                            key);
}

/// The token's fields for exactly this query and binding under this key, else nullopt. The mac is checked
/// first; the query hash and binding are then compared again without an early exit, and the result must
/// re-encode to the very text given, which refuses every non-canonical spelling of a number.
[[nodiscard]] inline std::optional<StartToken> decode_start_token(std::string_view text, const fsr::QueryHash& qh,
                                                                  std::string_view binding, const CursorKey& key) {
    namespace st = yuzu::shared::sealed_token;
    if (!valid_approval_binding(binding))
        return std::nullopt;
    const auto body = st::open(kStartTokenPrefix, kStartSealLabel, text, key, kMaxStartTokenBytes);
    if (!body)
        return std::nullopt;
    std::string_view f[4];
    std::string_view rest = *body;
    for (std::size_t i = 0; i < 3; ++i) {
        const auto dot = rest.find('.');
        if (dot == std::string_view::npos)
            return std::nullopt;
        f[i] = rest.substr(0, dot);
        rest = rest.substr(dot + 1);
    }
    f[3] = rest;
    const auto failed = start_detail::parse_decimal<unsigned>(f[0]);
    const auto serial = start_detail::parse_decimal<std::uint64_t>(f[1]);
    if (!failed || !serial || *failed >= kMaxFailedFirstSteps || *serial == 0 ||
        !st::mac_equal(f[2], start_detail::hash_hex(qh)) || !st::mac_equal(f[3], binding))
        return std::nullopt;
    const StartToken token{*failed, *serial};
    if (encode_start_token(token, qh, binding, key) != text)
        return std::nullopt;
    return token;
}

} // namespace yuzu::file_search
