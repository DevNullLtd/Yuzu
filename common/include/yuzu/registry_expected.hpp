#pragma once

/// @file registry_expected.hpp
/// The one parse of a registry rule's `expected` for REG_DWORD / REG_QWORD, shared by the agent
/// (`registry_support` in guard_registry.hpp, which decides what a write can encode) and the
/// server (guardian_rule_spec.cpp, which refuses at authoring time a rule the agent would refuse
/// to write). Extend this header; never fork a second parser.
///
/// Pure decision code only (#2549 firewall): no I/O, no store/wire types, no
/// server-trust-boundary authority.

#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace yuzu::registry_expected {

/// Strict decimal parse. The whole string must be consumed: no sign, no space, no `0x` prefix,
/// no trailing text, no empty input, no leading zero (the read-back is canonical decimal, so
/// `007` would never compare equal to its own write), and the value must fit the type.
template <typename T>
inline std::optional<T> parse_registry_uint(std::string_view s) {
    static_assert(std::is_unsigned_v<T>);
    if (s.empty() || (s.size() > 1 && s.front() == '0'))
        return std::nullopt;
    T v{};
    const char* end = s.data() + s.size();
    auto [ptr, ec] = std::from_chars(s.data(), end, v, 10);
    if (ec != std::errc{} || ptr != end)
        return std::nullopt;
    return v;
}
inline std::optional<std::uint32_t> parse_registry_dword(std::string_view s) {
    return parse_registry_uint<std::uint32_t>(s);
}
inline std::optional<std::uint64_t> parse_registry_qword(std::string_view s) {
    return parse_registry_uint<std::uint64_t>(s);
}

/// True when `expected` can be encoded for `value_type`: a numeric type needs a plain unsigned
/// decimal in range, REG_SZ and REG_EXPAND_SZ take any text, any other type string is not
/// writable.
inline bool expected_is_writable(std::string_view value_type, std::string_view expected) {
    if (value_type == "REG_DWORD")
        return parse_registry_dword(expected).has_value();
    if (value_type == "REG_QWORD")
        return parse_registry_qword(expected).has_value();
    return value_type == "REG_SZ" || value_type == "REG_EXPAND_SZ";
}

} // namespace yuzu::registry_expected
