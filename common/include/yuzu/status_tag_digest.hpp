#pragma once

// The status-tag state digest (ADR-0073 D3): ONE implementation, used by the
// agent (which sends it) and the server (which recomputes it over its merged
// view and compares).
//
// Canonical form, version 1:
//   - the input is the full STATE set (status_tag_classes.hpp); interval tags
//     are never part of it, because they are complete on every beat. This is a
//     CALLER precondition, not checked here: a caller holding one combined map
//     must pass only its state half, or every digest will differ;
//   - pairs are sorted by key bytes (unsigned byte order);
//   - each (key, value) pair is encoded as two byte strings, each preceded by
//     its length as a u32 little-endian;
//   - SHA-256 over the concatenation, truncated to the first 16 bytes,
//     rendered as "v1:" plus 32 lowercase hex characters.
// The empty set has a defined digest: "v1:" + the first 16 bytes of
// SHA-256("").
//
// Golden vectors: tests/unit/fixtures/status-tags/state_digest_v1.tsv, read by
// BOTH the agent and the server test suites (tests/unit/test_status_tag_digest.cpp
// is compiled into each). They were computed by an independent implementation
// (Python hashlib), so a change to the canonical form fails both suites.
//
// What it is NOT: an unauthenticated desync-detection value. It is not keyed or
// signed and is not an integrity, tamper-evidence or audit control; an agent
// can only describe its own tags, which it could misreport anyway. 128 bits is
// ample against accidental collisions, which is all a sync check needs.
//
// Versioning: the server verifies only the prefixes it implements. This file
// defines "v1:". A new canonical form is a new prefix, a new function and new
// vectors, never an edit to v1.
//
// Pure computation: no I/O, no clock, no store or wire types; OpenSSL's
// libcrypto (already a dependency of both binaries) supplies SHA-256. Allowed
// under the common/include firewall (#2549).

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

#include <openssl/evp.h>

namespace yuzu::status_tags {

inline constexpr std::string_view kDigestPrefixV1 = "v1:";
inline constexpr std::size_t kDigestHexChars = 32; // 16 bytes
inline constexpr std::size_t kDigestV1Size = kDigestPrefixV1.size() + kDigestHexChars;

/// True when `d` has the v1 shape: "v1:" followed by exactly 32 lowercase hex
/// characters. Says nothing about whether it matches any set.
[[nodiscard]] constexpr bool is_v1_digest(std::string_view d) noexcept {
    if (d.size() != kDigestV1Size || !d.starts_with(kDigestPrefixV1))
        return false;
    for (const char c : d.substr(kDigestPrefixV1.size())) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

namespace detail {

struct EvpMdCtxFree {
    void operator()(EVP_MD_CTX* c) const noexcept { EVP_MD_CTX_free(c); }
};

inline void append_u32le(std::string& out, std::size_t n) {
    if (n > (std::numeric_limits<std::uint32_t>::max)())
        throw std::length_error("status tag digest: item longer than 4 GiB");
    const auto v = static_cast<std::uint32_t>(n);
    for (int shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<char>((v >> shift) & 0xFFu));
}

/// Byte-order comparison of two keys (unsigned char), independent of the
/// platform's `char` signedness.
[[nodiscard]] inline bool key_bytes_less(std::string_view a, std::string_view b) noexcept {
    const std::size_t n =
        (std::min)(a.size(), b.size()); // parenthesised: <windows.h> min/max macros
    for (std::size_t i = 0; i < n; ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (ca != cb)
            return ca < cb;
    }
    return a.size() < b.size();
}

/// True when iterating a `const Range&` yields lvalue references, so a
/// string_view into an element outlives the loop iteration.
template <class Range>
concept yields_lvalue_elements =
    std::is_lvalue_reference_v<decltype(*std::begin(std::declval<const Range&>()))>;

} // namespace detail

/// The v1 canonical byte string the digest hashes. Exposed for the tests; the
/// production callers use state_digest_v1().
/// `pairs` is any range whose iterator yields an LVALUE element with `.first`
/// and `.second` convertible to std::string_view (std::map, std::unordered_map,
/// google::protobuf::Map, a vector of pairs). The function keeps string_views
/// into those elements while it sorts, so a range that yields elements by value
/// (a transform view, a generator) would leave them dangling: the requires
/// clause refuses it at compile time. Precondition: keys are unique (every map
/// type is); a duplicate key makes the result depend on input order.
template <class Range>
    requires detail::yields_lvalue_elements<Range>
[[nodiscard]] std::string canonical_state_bytes_v1(const Range& pairs) {
    std::vector<std::pair<std::string_view, std::string_view>> sorted;
    for (const auto& kv : pairs)
        sorted.emplace_back(std::string_view{kv.first}, std::string_view{kv.second});
    std::sort(sorted.begin(), sorted.end(), [](const auto& a, const auto& b) {
        return detail::key_bytes_less(a.first, b.first);
    });
    std::string out;
    std::size_t reserve = 0;
    for (const auto& [k, v] : sorted)
        reserve += 8 + k.size() + v.size();
    out.reserve(reserve);
    for (const auto& [k, v] : sorted) {
        detail::append_u32le(out, k.size());
        out.append(k);
        detail::append_u32le(out, v.size());
        out.append(v);
    }
    return out;
}

/// The v1 digest of a STATE set ("v1:" + 32 lowercase hex). Throws
/// std::runtime_error only if libcrypto cannot allocate or run SHA-256, and
/// std::length_error for an item over 4 GiB (impossible within the tag caps).
template <class Range>
    requires detail::yields_lvalue_elements<Range>
[[nodiscard]] std::string state_digest_v1(const Range& pairs) {
    const std::string bytes = canonical_state_bytes_v1(pairs);
    const std::unique_ptr<EVP_MD_CTX, detail::EvpMdCtxFree> ctx{EVP_MD_CTX_new()};
    std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
    unsigned int md_len = 0;
    if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) != 1 ||
        EVP_DigestFinal_ex(ctx.get(), md.data(), &md_len) != 1 || md_len < kDigestHexChars / 2)
        throw std::runtime_error("status tag digest: SHA-256 failed");
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out{kDigestPrefixV1};
    out.reserve(kDigestV1Size);
    for (std::size_t i = 0; i < kDigestHexChars / 2; ++i) {
        out.push_back(kHex[(md[i] >> 4) & 0xF]);
        out.push_back(kHex[md[i] & 0xF]);
    }
    return out;
}

} // namespace yuzu::status_tags
