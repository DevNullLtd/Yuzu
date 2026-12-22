#pragma once

/**
 * device_identity_win.hpp -- the Windows `domain` decision, pure so every host tests it. The OS
 * read is agent-core's (yuzu/agent/win_join_info.hpp).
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

/// An OS call that answered with an error: CONSTRAINED / PARTIAL, provenance `<prefix>:<token>`.
inline TypedStatus constrained(std::string_view prefix, const std::string& token) {
    return {YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
            std::format("{}:{}", prefix, token)};
}

/// `win32_<code>`, the token an answered OS error carries.
inline std::string win32_token(std::uint32_t code) {
    return std::format("win32_{}", code);
}

struct DomainAnswer {
    std::vector<std::string> rows;
    int rc = 0;
    std::optional<TypedStatus> status; ///< set when the read answered with an error
};

inline constexpr std::string_view kJoinProvenance = "windows:device_identity:join_information";

/// Declares an answer's typed status, if it has one. Templated over the context so a test can pass a
/// recording fake.
template <typename Ctx, typename Answer> inline void emit_status(Ctx& ctx, const Answer& answer) {
    if (answer.status)
        ctx.set_result_status(answer.status->status, answer.status->completeness,
                              answer.status->provenance);
}

/// A read that did not answer gives no rows and rc 1 (the shell forwards its bounded cause): daily
/// sync requires `domain`, so it skips the cycle instead of storing N/A / false as a real answer.
/// A read that answered with an error does the same, carrying `win32_<code>`: a failed query is
/// never "not joined".
inline DomainAnswer domain_answer(const yuzu::agent::win::JoinInfoRead& read) {
    if (read.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (read.nerr != 0)
        return {{}, 1, constrained(kJoinProvenance, win32_token(read.nerr))};
    const bool named = read.has_name;
    const bool joined = named && read.join_status == kJoinStatusDomain;
    return {{"domain|" + (named && !read.name.empty() ? read.name : std::string{"N/A"}),
             joined ? "joined|true" : "joined|false"},
            0,
            std::nullopt};
}

struct OuAnswer {
    std::vector<std::string> rows;
    int rc = 0;
    std::optional<TypedStatus> status; ///< set when a read answered with an error
};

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
inline OuAnswer ou_answer(const yuzu::agent::win::JoinInfoRead& join, ReadDn&& read_dn) {
    if (join.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (join.nerr != 0)
        return {{}, 1, constrained(kJoinProvenance, win32_token(join.nerr))};
    if (!(join.has_name && join.join_status == kJoinStatusDomain))
        return {{"ou|N/A"}, 0, std::nullopt};
    const yuzu::agent::win::ComputerDnRead dn = read_dn();
    if (dn.status != yuzu::agent::BoundedStatus::Completed)
        return {{}, 1, std::nullopt};
    if (dn.win_error != 0)
        return {{}, 1, constrained(kComputerObjectProvenance, win32_token(dn.win_error))};
    if (dn.dn.empty())
        return {{}, 1, constrained(kComputerObjectProvenance, "empty")};
    return {{"ou|" + yuzu::util::safe_output_field(ou_from_dn(dn.dn))}, 0, std::nullopt};
}

} // namespace yuzu::device_identity::win
