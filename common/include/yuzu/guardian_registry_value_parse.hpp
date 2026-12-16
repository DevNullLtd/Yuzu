#pragma once

/// @file guardian_registry_value_parse.hpp
/// The one parse of a Guaranteed State registry rule's `expected` for the numeric value
/// types, shared by the agent (which writes it, `guard_registry.hpp`) and the server
/// (which refuses it at authoring time, `guardian_rule_spec.cpp`, #10159) so the two
/// cannot disagree on what can be written.
///
/// Pure decision code only (#2549 firewall): no I/O, no store/wire types, no
/// server-trust-boundary authority.

#include <charconv>
#include <cstdint>
#include <optional>
#include <string_view>
#include <type_traits>

namespace yuzu::guardian {

/// Strict decimal parse of a rule's `expected` for REG_DWORD / REG_QWORD. The whole
/// string must be consumed: no sign, no space, no `0x` prefix, no trailing text,
/// no empty input, no leading zero (the read-back is canonical decimal, so `007`
/// would never compare equal to its own write), and the value must fit the type.
/// nullopt means refuse.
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

} // namespace yuzu::guardian
