/**
 * component_root.hpp -- the operator root of the components plugin: the one directory a request may name
 * in place of the machine roots, parsed here and judged by the OS leg.
 *
 * Pure: no I/O and no OS call of its own. The Windows drive type is injected (local_path::win_refusal), so
 * the unit test (tests/unit/test_component_root.cpp) runs every case on every OS.
 *
 * PARSE. A root is one absolute, lexically plain directory path of at most kMaxRootBytes: no NUL or other
 * control byte, no empty, "." or ".." component (nothing is resolved here, so nothing is hidden by a
 * spelling), and never the whole filesystem (`/`, or a drive root): that is the sweep's roots, not an
 * operator's. One trailing separator is dropped. Windows takes a drive-letter path only; a UNC, device or
 * non-fixed-drive spelling is refused by the shared local-path policy.
 *
 * CAUSES. A root the plugin will not walk is a constrained answer with zero rows and exactly one cause
 * token (RootCause), never an empty `supported` one. The leg's own answers (fs_read::ReadStatus from the
 * checked open, fs_walk::RootState from the root check) map to a cause here, each in an exhaustive switch,
 * so a status added to either vocabulary does not compile until a cause names it.
 */
#pragma once

#include <fs_read.hpp>
#include <fs_walk.hpp>
#include <local_path_policy.hpp>

#include <algorithm>
#include <cstddef>
#include <expected>
#include <optional>
#include <string>
#include <string_view>

namespace yuzu::components {

enum class RootCause { invalid, not_found, link, refused, not_directory, unreadable };

[[nodiscard]] constexpr std::string_view to_token(RootCause c) noexcept {
    switch (c) {
    case RootCause::invalid: return "root_invalid";
    case RootCause::not_found: return "root_not_found";
    case RootCause::link: return "root_link";
    case RootCause::refused: return "root_refused";
    case RootCause::not_directory: return "root_not_directory";
    case RootCause::unreadable: return "root_unreadable";
    }
    return "root_unreadable"; // unreachable for a valid enumerator
}

/// The longest root accepted (PATH_MAX): a longer one names nothing a leg can open.
inline constexpr std::size_t kMaxRootBytes = 4096;

namespace root_detail {

/// No control byte (C0, DEL), no empty component (a doubled separator) and no "." or ".." component in
/// `body`, the path after its anchor, split on `sep`. One trailing separator was dropped by the caller.
[[nodiscard]] inline bool plain_components(std::string_view body, char sep) noexcept {
    for (const char c : body)
        if (static_cast<unsigned char>(c) < 0x20 || static_cast<unsigned char>(c) == 0x7F)
            return false;
    for (std::size_t at = 0; at <= body.size();) {
        const std::size_t end = (std::min)(body.find(sep, at), body.size());
        const std::string_view comp = body.substr(at, end - at);
        if (comp.empty() || comp == "." || comp == "..")
            return false;
        at = end + 1;
    }
    return true;
}

} // namespace root_detail

/// The POSIX root a request names, or why it is refused: root_invalid for everything the parse rules above
/// name. The path is not looked at.
[[nodiscard]] inline std::expected<std::string, RootCause> parse_posix_root(std::string_view raw) {
    if (raw.size() < 2 || raw.size() > kMaxRootBytes || raw.front() != '/')
        return std::unexpected(RootCause::invalid);
    if (raw.back() == '/')
        raw.remove_suffix(1);
    if (raw.empty() || !root_detail::plain_components(raw.substr(1), '/'))
        return std::unexpected(RootCause::invalid);
    return std::string(raw);
}

/// The Windows root a request names, in the one canonical spelling (`X:\a\b`), or why it is refused.
/// `drive_type_of_letter(char)` is the OS drive type of `<letter>:\`, asked at most once, for the shared
/// local-path policy: a UNC, device, reserved-name or non-fixed-drive spelling is root_refused. Every other
/// shape that is not `X:\<plain components>` (relative, rooted at the current drive, a drive root) is
/// root_invalid.
template <class DriveTypeFn>
[[nodiscard]] std::expected<std::string, RootCause> parse_windows_root(std::string_view raw,
                                                                       DriveTypeFn&& drive_type_of_letter) {
    if (raw.empty() || raw.size() > kMaxRootBytes)
        return std::unexpected(RootCause::invalid);
    if (yuzu::shared::local_path::win_refusal(raw, drive_type_of_letter) != yuzu::shared::local_path::Refusal::none)
        return std::unexpected(RootCause::refused);
    // The long-path prefix is the one spelling kept from a drive path; the rest of the parse is the
    // plain `X:\` form.
    if (raw.starts_with("\\\\?\\") || raw.starts_with("//?/"))
        raw.remove_prefix(4);
    if (raw.size() < 4 || yuzu::shared::local_path::win_drive_letter(raw) == 0 || (raw[2] != '\\' && raw[2] != '/'))
        return std::unexpected(RootCause::invalid);
    std::string body(raw.substr(3));
    for (char& c : body)
        if (c == '/')
            c = '\\';
    if (!body.empty() && body.back() == '\\')
        body.pop_back();
    if (body.empty() || !root_detail::plain_components(body, '\\'))
        return std::unexpected(RootCause::invalid);
    return std::string(raw.substr(0, 2)) + '\\' + body;
}

/// The cause of a checked open that failed (fs_read::ReadStatus), exhaustive. nullopt for `ok`: the root
/// opened.
[[nodiscard]] constexpr std::optional<RootCause> root_cause_of(yuzu::shared::fs_read::ReadStatus s) noexcept {
    using S = yuzu::shared::fs_read::ReadStatus;
    switch (s) {
    case S::ok: return std::nullopt;
    case S::not_found: return RootCause::not_found;
    case S::link: return RootCause::link;
    case S::not_regular: return RootCause::not_directory;
    case S::placeholder:
    case S::mount_refused:
    case S::refused: return RootCause::refused;
    case S::invalid: return RootCause::invalid;
    case S::permission_denied:
    case S::io:
    case S::busy:
    case S::partial:
    case S::unanswered:
    case S::changed: return RootCause::unreadable;
    }
    return RootCause::unreadable; // unreachable for a valid enumerator
}

/// The cause of a root check (fs_walk::RootState), exhaustive. nullopt for `ok`.
[[nodiscard]] constexpr std::optional<RootCause> root_cause_of(yuzu::shared::fs_walk::RootState s) noexcept {
    using S = yuzu::shared::fs_walk::RootState;
    switch (s) {
    case S::ok: return std::nullopt;
    case S::is_link: return RootCause::link;
    case S::not_found: return RootCause::not_found;
    case S::not_a_directory: return RootCause::not_directory;
    case S::network_mount:
    case S::permission_denied:
    case S::other: return RootCause::unreadable;
    }
    return RootCause::unreadable; // unreachable for a valid enumerator
}

} // namespace yuzu::components
