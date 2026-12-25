#pragma once

/**
 * device_identity_win.hpp -- the Windows `domain`, `ou` and `site` decisions, pure so every host
 * tests them. The OS reads are agent-core's (win_join_info.hpp, win_directory_read.hpp).
 */

#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <yuzu/agent/win_directory_read.hpp>
#include <yuzu/agent/win_join_info.hpp>
#include <yuzu/plugin.h>
#include <yuzu/string_utils.hpp>

namespace yuzu::device_identity::win {

/// NetSetupDomainName in NETSETUP_JOIN_STATUS; the plugin static_asserts it against the SDK.
inline constexpr std::uint32_t kJoinStatusDomain = 3;

/// A typed result status an answer asks the shell to declare.
struct TypedStatus {
    YuzuResultStatus status = YUZU_RESULT_STATUS_UNDECLARED;
    YuzuResultCompleteness completeness = YUZU_RESULT_COMPLETENESS_UNKNOWN;
    std::string provenance;
};

/// A result status for a read that gave no usable value: `status` / PARTIAL, provenance
/// `<prefix>:<token>`. CONSTRAINED when the action withholds its row, UNAVAILABLE when it writes
/// `-`.
inline TypedStatus partial(YuzuResultStatus status, std::string_view prefix,
                           const std::string& token) {
    return {status, YUZU_RESULT_COMPLETENESS_PARTIAL, std::format("{}:{}", prefix, token)};
}

/// `win32_<code>`, the token an answered OS error carries.
inline std::string win32_token(std::uint32_t code) {
    return std::format("win32_{}", code);
}

/// What a Windows action writes: its rows, its return code, and the typed status a read that
/// answered with an error asks for.
struct Answer {
    std::vector<std::string> rows;
    int rc = 0;
    std::optional<TypedStatus> status;
};

inline constexpr std::string_view kJoinProvenance = "windows:device_identity:join_information";

/// Declares an answer's typed status, if it has one. Templated over the context so a test can pass a
/// recording fake.
template <typename Ctx> inline void emit_status(Ctx& ctx, const Answer& answer) {
    if (answer.status)
        ctx.set_result_status(answer.status->status, answer.status->completeness,
                              answer.status->provenance);
}

/// A read that did not answer gives no rows and rc 1 (the shell forwards its bounded cause): daily
/// sync requires `domain`, so it skips the cycle instead of storing N/A / false as a real answer.
/// A read that answered with an error does the same, carrying `win32_<code>`: a failed query is
/// never "not joined".
inline Answer domain_answer(const yuzu::agent::win::JoinInfoRead& read) {
    if (read.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (read.nerr != 0)
        return {{},
                1,
                partial(YUZU_RESULT_STATUS_CONSTRAINED, kJoinProvenance, win32_token(read.nerr))};
    const bool named = read.has_name;
    const bool joined = named && read.join_status == kJoinStatusDomain;
    return {{"domain|" + (named && !read.name.empty() ? yuzu::util::safe_output_field(read.name)
                                                       : std::string{"N/A"}),
             joined ? "joined|true" : "joined|false"},
            0,
            std::nullopt};
}

inline constexpr std::string_view kComputerObjectProvenance =
    "windows:device_identity:computer_object_name";

/// The organizational unit part of a distinguished name: from its first `OU=`, "N/A" when it has none.
inline std::string ou_from_dn(std::string_view dn) {
    const auto at = dn.find("OU=");
    return at == std::string_view::npos ? std::string{"N/A"} : std::string{dn.substr(at)};
}

/// The `ou` decision. `read_dn` runs only for a host joined to a domain, so a workgroup host makes
/// no directory call. A read that did not answer gives no row and rc 1 (the shell forwards its
/// bounded cause); so does an answered error or an empty name, which carry their own cause: no
/// Win32 error is ever read as "no OU".
template <typename ReadDn>
inline Answer ou_answer(const yuzu::agent::win::JoinInfoRead& join, ReadDn&& read_dn) {
    if (join.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (join.nerr != 0)
        return {{},
                1,
                partial(YUZU_RESULT_STATUS_CONSTRAINED, kJoinProvenance, win32_token(join.nerr))};
    if (!(join.has_name && join.join_status == kJoinStatusDomain))
        return {{"ou|N/A"}, 0, std::nullopt};
    const yuzu::agent::win::ComputerDnRead dn = read_dn();
    if (dn.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (dn.win_error != 0)
        return {{},
                1,
                partial(YUZU_RESULT_STATUS_CONSTRAINED, kComputerObjectProvenance,
                        win32_token(dn.win_error))};
    if (dn.dn.empty())
        return {{},
                1,
                partial(YUZU_RESULT_STATUS_CONSTRAINED, kComputerObjectProvenance, "empty")};
    return {{"ou|" + yuzu::util::safe_output_field(ou_from_dn(dn.dn))}, 0, std::nullopt};
}

/// ERROR_NO_SITENAME: the host is in no site (a workgroup host, or a domain host with no site for
/// its address). The plugin static_asserts it against the SDK.
inline constexpr std::uint32_t kErrorNoSiteName = 1919;

inline constexpr std::string_view kDirectorySiteProvenance = "windows:device_identity:directory_site";

/// The `site` decision. A read that did not answer writes `site|-` (the shell forwards its bounded
/// cause); a host in no site, or an empty name, reads N/A; any other answered error writes `site|-`
/// and names its Win32 code. Never an empty name as a value.
inline Answer site_answer(const yuzu::agent::win::DirectorySiteRead& read) {
    if (read.status != yuzu::agent::BoundedStatus::Completed)
        return {{"site|-"}, 0, std::nullopt};
    if (read.win_error == kErrorNoSiteName || (read.win_error == 0 && read.site.empty()))
        return {{"site|N/A"}, 0, std::nullopt};
    if (read.win_error != 0)
        return {{"site|-"},
                0,
                partial(YUZU_RESULT_STATUS_UNAVAILABLE, kDirectorySiteProvenance,
                        win32_token(read.win_error))};
    return {{"site|" + yuzu::util::safe_output_field(read.site)}, 0, std::nullopt};
}

} // namespace yuzu::device_identity::win
