#pragma once

// protocols_registry.hpp -- the registry readers the Windows parsers of the certificates `protocols` action share: the value
// types and Win32 errors they read, the refusal reason of a key or value that answered an error, and the four-state read
// of one value (reg_probe, reg_number, reg_sha1). Pure over agent-core's RegKeyValues; no I/O.

#include "protocols_model.hpp"

#include <yuzu/agent/win_registry_read.hpp>

#include <cctype>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace yuzu::certificates_protocols {

namespace detail {

// The registry value types and Win32 errors this report reads, named once.
inline constexpr std::uint32_t kRegSz = 1;      ///< REG_SZ
inline constexpr std::uint32_t kRegBinary = 3;  ///< REG_BINARY
inline constexpr std::uint32_t kRegDword = 4;   ///< REG_DWORD
inline constexpr std::uint32_t kRegQword = 11;  ///< REG_QWORD
/// ERROR_FILE_NOT_FOUND: the ONLY error that means a value or a key is absent (or a child was deleted since it
/// was listed). Every other error, ERROR_ACCESS_DENIED (5) above all, is a read that failed.
inline constexpr std::uint32_t kErrorFileNotFound = 2;
/// ERROR_PATH_NOT_FOUND: the key itself is missing (an empty answer, as with ERROR_FILE_NOT_FOUND).
inline constexpr std::uint32_t kErrorPathNotFound = 3;
/// ERROR_ACCESS_DENIED: the agent may not read the key or the value. A key, child or value that answers it ends the
/// source with `permission_denied` rather than `unreadable`.
inline constexpr std::uint32_t kErrorAccessDenied = 5;

/// The coverage reason of a registry key, child or value that answered `win_error` (never 2 or 3; 0 when the error is not
/// known, which reads `unreadable`).
[[nodiscard]] inline Reason refusal_reason(std::uint32_t win_error) {
    return win_error == kErrorAccessDenied ? reason::permission_denied : reason::unreadable;
}

inline std::string hex_lower(std::span<const std::uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto b : bytes) {
        out += kHex[b >> 4];
        out += kHex[b & 0xF];
    }
    return out;
}

/// A certificate thumbprint as the registry or a UI shows it (hex, optionally spaced or colon
/// separated, either case) -> 40 lowercase hex; nullopt when it is not exactly a SHA-1.
[[nodiscard]] inline std::optional<std::string> normalize_thumbprint(std::string_view s) {
    std::string out;
    for (const char c : s) {
        if (c == ' ' || c == ':')
            continue;
        if (std::isxdigit(static_cast<unsigned char>(c)) == 0)
            return std::nullopt;
        out += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (out.size() != 40)
        return std::nullopt;
    return out;
}

/// The four answers of reading one registry value, shared by every registry parser:
///   value       read cleanly (the type may still be the wrong one for the caller: see reg_number, reg_sha1);
///   absent      the value is not there (ERROR_FILE_NOT_FOUND): the caller's default applies;
///   invalid     the value is there but its data is not usable (wrong type, too short or over the cap);
///   unreadable  the query failed (ERROR_ACCESS_DENIED, ...): never read as absent, no default row; the query's
///               error is carried (`win_error`) and names the reason through refusal_reason.
enum class RegState { value, absent, invalid, unreadable };

struct RegProbe {
    RegState state = RegState::absent;
    const yuzu::agent::win::RegValue* value = nullptr; ///< set for `value` and `invalid`
    std::uint32_t win_error = 0;                       ///< set for `unreadable`: the error of the query
};

/// agent-core reports a value it could not query as not present WITH the error of the query, and a value whose
/// data it did not return (ERROR_INVALID_DATA 13, ERROR_MORE_DATA 234) as present with that error. A value the
/// answer does not list is absent.
[[nodiscard]] inline RegProbe reg_probe(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    for (const auto& v : k.values) {
        if (v.name != name)
            continue;
        if (!v.present)
            return v.win_error == kErrorFileNotFound ? RegProbe{RegState::absent, nullptr, 0}
                                                     : RegProbe{RegState::unreadable, nullptr, v.win_error};
        return {v.win_error == 0 ? RegState::value : RegState::invalid, &v};
    }
    return {};
}

/// A REG_DWORD or REG_QWORD value; any other type is `invalid`.
struct RegNumber {
    RegState state = RegState::absent;
    std::uint64_t n = 0;
    std::uint32_t win_error = 0; ///< set for `unreadable`
};
[[nodiscard]] inline RegNumber reg_number(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    const auto p = reg_probe(k, name);
    if (p.state != RegState::value)
        return {p.state, 0, p.win_error};
    if (p.value->type != kRegDword && p.value->type != kRegQword)
        return {RegState::invalid, 0, 0};
    return {RegState::value, p.value->number, 0};
}

/// A SHA-1 held either as 20 REG_BINARY bytes or as a REG_SZ hex string; anything else, or the wrong size or
/// digits, is `invalid`. `hex` is 40 lowercase hex when the state is `value`.
struct RegSha1 {
    RegState state = RegState::absent;
    std::string hex;
    std::uint32_t win_error = 0; ///< set for `unreadable`
};
[[nodiscard]] inline RegSha1 reg_sha1(const yuzu::agent::win::RegKeyValues& k, std::string_view name) {
    const auto p = reg_probe(k, name);
    if (p.state != RegState::value)
        return {p.state, {}, p.win_error};
    if (p.value->type == kRegBinary && p.value->bytes.size() == 20)
        return {RegState::value, hex_lower(p.value->bytes), 0};
    if (p.value->type == kRegSz)
        if (auto h = normalize_thumbprint(p.value->text))
            return {RegState::value, std::move(*h), 0};
    return {RegState::invalid, {}, 0};
}

/// A key whose value could not be read: origin unknown, value `unreadable`, and the source says so (it is never
/// complete, and no default row stands in for what could not be read).
[[nodiscard]] inline bool emit_unreadable(Emitter& out, const FileCtx& where, Role role, const std::string& scope,
                                          std::string key, std::uint32_t win_error = 0) {
    out.end().note(CoverageState::inaccessible, refusal_reason(win_error));
    return out.emit(make_setting(where, role, Origin::unknown, 0, scope, std::move(key), "unreadable"));
}

/// A flag held as a number: zero is `no`, anything else `yes`.
[[nodiscard]] inline const char* yes_no_of(std::uint64_t n) noexcept {
    return n == 0 ? "no" : "yes";
}

/// One `key` row from one registry number: the value as `words` spells it, `invalid_type` for a value of another type,
/// `unreadable` for a failed read (never a default), and `absent_value` as a default row for an absent value. False when
/// the sink refuses the row.
template <typename Words>
[[nodiscard]] inline bool emit_reg_number(Emitter& out, const FileCtx& where, Role role, const std::string& scope,
                                          std::string_view key, const RegNumber& n, Words&& words,
                                          std::string_view absent_value) {
    switch (n.state) {
    case RegState::value:
        return out.emit(make_setting(where, role, Origin::explicit_, 0, scope, std::string(key), words(n.n)));
    case RegState::invalid:
        return out.emit(make_setting(where, role, Origin::unknown, 0, scope, std::string(key), "invalid_type"));
    case RegState::unreadable:
        return emit_unreadable(out, where, role, scope, std::string(key), n.win_error);
    case RegState::absent:
        break;
    }
    return out.emit(make_default(where, role, scope, std::string(key), absent_value));
}

} // namespace detail

} // namespace yuzu::certificates_protocols
