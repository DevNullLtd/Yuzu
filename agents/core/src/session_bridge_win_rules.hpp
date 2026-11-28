#pragma once

// session_bridge_win_rules.hpp -- the pure rules of the Windows session backend: which strings may
// enter a security descriptor, the pipe and task descriptors themselves, which peer owns the pipe a
// helper may talk to, and how the three bounded reads (session list, account SIDs, registry
// fallback) become the list of sessions a call reaches. No Windows type, no OS call, no clock: it
// compiles and is tested on every OS. The shell that makes the calls is session_bridge_win.cpp.

#include "session_bridge_route.hpp"

#include <yuzu/agent/win_account_sid.hpp>
#include <yuzu/agent/win_registry_read.hpp>
#include <yuzu/agent/win_wts_sessions.hpp>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace yuzu::agent {

/// The service SID Windows derives from a service name (the operating system's naming rule for
/// service SIDs: S-1-5-80 and the five little-endian words of the SHA-1 of the upper-cased UTF-16LE
/// name). It is a name derivation, not a protection. Empty for an empty name or one that is not
/// ASCII (case folding beyond ASCII is the operating system's, and is not reproduced here).
/// Defined in session_bridge.cpp.
[[nodiscard]] YUZU_EXPORT std::string service_sid(std::string_view service_name);

// ── Strings that enter a security descriptor ─────────────────────────────────

inline constexpr std::size_t kMaxSidStringBytes = 184;
inline constexpr std::string_view kLocalSystemSid = "S-1-5-18";

/// `S-1-` and then decimal groups joined by single hyphens, at most 184 bytes. Every SID that is
/// put into an SDDL string passes this first, so that text read from the registry cannot add an
/// access control entry of its own.
[[nodiscard]] inline bool valid_sid_string(std::string_view s) {
    constexpr std::string_view prefix = "S-1-";
    if (s.size() > kMaxSidStringBytes || !s.starts_with(prefix))
        return false;
    const std::string_view rest = s.substr(prefix.size());
    if (rest.empty() || rest.front() == '-' || rest.back() == '-')
        return false;
    char before = 0;
    for (const char c : rest) {
        const bool digit = c >= '0' && c <= '9';
        if (!digit && c != '-')
            return false;
        if (c == '-' && before == '-')
            return false;
        before = c;
    }
    return true;
}

/// A pipe name suffix the daemon generated: 32 lower-case hexadecimal characters. The helper
/// checks its argument against this before it opens anything.
[[nodiscard]] inline bool valid_pipe_suffix(std::string_view s) {
    return s.size() == 32 && std::ranges::all_of(s, [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

/// What the helper's user may do to the pipe: FILE_GENERIC_READ (0x120089) and FILE_WRITE_DATA
/// (0x2), as the UCB-0 probe built it. Never FILE_CREATE_PIPE_INSTANCE (FILE_APPEND_DATA, 0x4):
/// the user cannot add an instance of the daemon's pipe.
inline constexpr std::uint32_t kPipeUserAccess = 0x00120089u | 0x00000002u;
static_assert((kPipeUserAccess & 0x00000004u) == 0);

/// The descriptor of the daemon's pipe: the daemon owns it and has full control, and the target
/// user may read and write data and nothing else. nullopt when either SID is not valid.
[[nodiscard]] inline std::optional<std::string> pipe_sddl(std::string_view daemon_sid,
                                                          std::string_view user_sid) {
    if (!valid_sid_string(daemon_sid) || !valid_sid_string(user_sid))
        return std::nullopt;
    return std::format("O:{0}D:P(A;;GA;;;{0})(A;;0x{1:x};;;{2})", daemon_sid, kPipeUserAccess,
                       user_sid);
}

/// The descriptor of the helper's scheduled task: SYSTEM and Administrators full control, the
/// service SID read and execute. nullopt when the SID is not valid.
[[nodiscard]] inline std::optional<std::string> task_sddl(std::string_view service_sid_text) {
    if (!valid_sid_string(service_sid_text))
        return std::nullopt;
    return std::format("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{})", service_sid_text);
}

/// Descriptor text a caller hands to the task registration: only the characters task_sddl() and the
/// well-known SDDL aliases use, so nothing else can reach the Task Scheduler as security text.
[[nodiscard]] inline bool valid_task_sddl(std::string_view s) {
    return !s.empty() && s.size() <= 512 && s.starts_with("D:") &&
           std::ranges::all_of(s, [](char c) {
               return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '(' ||
                      c == ')' || c == ';' || c == '-';
           });
}

/// Whether the owner of the pipe a helper opened is the daemon: LocalSystem, or the service's own
/// SID (the daemon runs under either).
[[nodiscard]] inline bool accepted_pipe_owner(std::string_view owner_sid,
                                              std::string_view service_sid_text) {
    if (!valid_sid_string(owner_sid))
        return false;
    return owner_sid == kLocalSystemSid ||
           (valid_sid_string(service_sid_text) && owner_sid == service_sid_text);
}

// ── Sessions ─────────────────────────────────────────────────────────────────

/// Where the registry keeps the signed-in user of each session (not documented by the vendor;
/// readable by Users). Both names are compile-time constants, as win_registry_read.hpp requires.
inline constexpr std::string_view kSessionDataKey =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI\\SessionData";
inline constexpr std::string_view kRegValueUserSid = "LoggedOnUserSID";
inline constexpr std::string_view kRegValueSamUser = "LoggedOnSAMUser";
inline constexpr std::size_t kMaxSamUserBytes = 256;

namespace winrules_detail {

inline constexpr std::uint32_t kErrorFileNotFound = 2;

struct RegistryRow {
    std::uint32_t session_id{0};
    std::string account;
    std::string sid;
};

struct RegistryRows {
    bool usable{false}; ///< the read completed with no error: its rows may be used
    bool whole{false};  ///< usable, not cut, and no child is unreadable: the list is the whole list
    std::vector<RegistryRow> rows;
};

enum class ValueState { value, absent, bad };

[[nodiscard]] inline ValueState value_state(const win::RegKeyValues& child, std::string_view name,
                                            const std::string*& text) {
    for (const auto& v : child.values) {
        if (v.name != name)
            continue;
        if (v.present && v.win_error == 0) {
            text = &v.text;
            return ValueState::value;
        }
        return !v.present && v.win_error == kErrorFileNotFound ? ValueState::absent
                                                               : ValueState::bad;
    }
    return ValueState::bad; // the read did not answer for it
}

/// A child name that is a session id: decimal digits only, and a number that fits.
[[nodiscard]] inline std::optional<std::uint32_t> parse_session_id(std::string_view s) {
    std::uint32_t id = 0;
    const auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), id);
    if (s.empty() || ec != std::errc{} || end != s.data() + s.size())
        return std::nullopt;
    return id;
}

[[nodiscard]] inline bool valid_sam_user(std::string_view s) {
    return s.size() <= kMaxSamUserBytes &&
           std::ranges::none_of(s, [](char c) { return static_cast<unsigned char>(c) < 0x20 ||
                                                       static_cast<unsigned char>(c) == 0x7f; });
}

/// The rows of one SessionData read. A read is usable only when it completed with no error. A child
/// whose name is not a session id is skipped, as is one with no user in either value (nobody is
/// signed in there). Any other child or value error, or a value that fails its check, makes the
/// child unreadable: it is neither used nor left out of the question "is this the whole list".
[[nodiscard]] inline RegistryRows read_registry_rows(const win::RegRead& reg) {
    RegistryRows out;
    if (reg.status != BoundedStatus::Completed || reg.win_error != 0)
        return out;
    out.usable = true;
    bool unreadable = false;
    for (const auto& child : reg.keys) {
        const auto session_id = parse_session_id(child.child);
        if (!session_id)
            continue;
        if (child.win_error != 0) {
            unreadable = true;
            continue;
        }
        const std::string* sid = nullptr;
        const std::string* sam = nullptr;
        const ValueState sid_state = value_state(child, kRegValueUserSid, sid);
        const ValueState sam_state = value_state(child, kRegValueSamUser, sam);
        if (sid_state == ValueState::absent && sam_state == ValueState::absent)
            continue;
        if (sid_state != ValueState::value || sam_state != ValueState::value ||
            !valid_sid_string(*sid) || !valid_sam_user(*sam)) {
            unreadable = true;
            continue;
        }
        out.rows.push_back({*session_id, *sam, *sid});
    }
    out.whole = !reg.truncated && !unreadable;
    return out;
}

} // namespace winrules_detail

/// A session that has a user signed in and is in use: the ones a call reaches.
[[nodiscard]] inline bool is_active_user_session(const win::WtsSession& s) {
    return s.state == win::kWtsActive && !s.user.empty();
}

/// DOMAIN\name as the lookup and the registry know the account; the name alone when there is no
/// domain.
[[nodiscard]] inline std::string session_account(const win::WtsSession& s) {
    return s.domain.empty() ? s.user : s.domain + "\\" + s.user;
}

namespace winrules_detail {

/// The SID the lookup answered for `account` as a user account, or empty.
[[nodiscard]] inline std::string looked_up_sid(const win::AccountSidsRead& sids,
                                               std::string_view account) {
    if (sids.status != BoundedStatus::Completed)
        return {};
    for (const auto& e : sids.entries)
        if (e.win_error == 0 && e.sid_use == win::kSidTypeUser && valid_sid_string(e.sid) &&
            same_account(e.account, account))
            return e.sid;
    return {};
}

} // namespace winrules_detail

/// Whether the registry has to be read too: the session list is not usable, or an active user's
/// SID was not answered by the lookup. A list cut at its cap is answered too_many without it.
[[nodiscard]] inline bool registry_needed(const win::WtsSessionsRead& wts,
                                          const win::AccountSidsRead& sids) {
    if (wts.status != BoundedStatus::Completed || !wts.enumerated)
        return true;
    if (wts.truncated)
        return false;
    return std::ranges::any_of(wts.sessions, [&](const win::WtsSession& s) {
        return is_active_user_session(s) &&
               winrules_detail::looked_up_sid(sids, session_account(s)).empty();
    });
}

/// The sessions a call reaches, from the three bounded reads.
///
/// With a usable session list (completed, enumerated, whole): every active session that has a user
/// is a target, and none is dropped. Its SID is the SidTypeUser answer of the SID read for that
/// DOMAIN\name; else the SID of the registry row that names the same account (case-insensitively);
/// else the target stays in the list with no SID, for the caller to report as not reachable. A list
/// cut at its cap is too_many.
///
/// Without one, the registry is the only source and carries no session state, so its rows are
/// accepted only when the list can be shown whole; anything else is unavailable and nothing starts.
[[nodiscard]] inline SessionListing resolve_sessions(const win::WtsSessionsRead& wts,
                                                     const win::AccountSidsRead& sids,
                                                     const win::RegRead& reg) {
    using winrules_detail::RegistryRow;
    const winrules_detail::RegistryRows registry = winrules_detail::read_registry_rows(reg);
    SessionListing out;

    const bool wts_usable = wts.status == BoundedStatus::Completed && wts.enumerated;
    if (wts_usable) {
        if (wts.truncated) {
            out.state = ListingState::too_many;
            return out;
        }
        out.state = ListingState::usable;
        for (const auto& s : wts.sessions) {
            if (!is_active_user_session(s))
                continue;
            SessionTarget target;
            target.session_id = s.session_id;
            target.account = session_account(s);
            target.user_sid = winrules_detail::looked_up_sid(sids, target.account);
            if (target.user_sid.empty() && registry.usable) {
                const auto row = std::ranges::find_if(registry.rows, [&](const RegistryRow& r) {
                    return same_account(r.account, target.account);
                });
                if (row != registry.rows.end())
                    target.user_sid = row->sid;
            }
            out.targets.push_back(std::move(target));
        }
        return out;
    }

    if (!registry.whole || registry.rows.empty())
        return out; // unavailable: fail closed
    out.state = ListingState::usable;
    for (const auto& row : registry.rows)
        out.targets.push_back({row.session_id, row.account, row.sid});
    return out;
}

} // namespace yuzu::agent
