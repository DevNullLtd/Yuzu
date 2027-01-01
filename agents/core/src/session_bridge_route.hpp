#pragma once

// session_bridge_route.hpp -- the pure decisions of the user-session bridge: which session tables a
// plugin may declare, where one action runs, which sessions a call reaches, and what the answer
// says. No OS call, no I/O, no clock.

#include <yuzu/agent/plugin_loader.hpp> // is_valid_plugin_name
#include <yuzu/plugin.h>

#include <session_bridge_wire.hpp> // printable_text, the storage-key limit

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace yuzu::agent {

#if defined(_WIN32)
inline constexpr std::uint32_t kHostSessionOs = YUZU_SESSION_OS_WINDOWS;
#elif defined(__APPLE__)
inline constexpr std::uint32_t kHostSessionOs = YUZU_SESSION_OS_MACOS;
#else
inline constexpr std::uint32_t kHostSessionOs = YUZU_SESSION_OS_LINUX;
#endif

inline constexpr std::size_t kMaxSessionActions = 32;
inline constexpr std::size_t kMaxSessionCollectors = 8;
inline constexpr std::size_t kMaxSessionStorageKeys = yuzu::shared::session_wire::kMaxStorageValues;
inline constexpr std::uint32_t kMaxSessionDeadlineSeconds = 3600;
inline constexpr std::uint32_t kDefaultSessionDeadlineSeconds = 120;
/// Parameters the host takes for itself on a session action; the plugin never receives them.
inline constexpr std::string_view kParamSessionUser = "session_user";
inline constexpr std::string_view kParamAnswerWindow = "answer_window_minutes";
/// Most sessions one call may reach.
inline constexpr std::size_t kMaxCallSessions = 32;

// ── Declarations ─────────────────────────────────────────────────────────────

struct SessionDeclarations {
    std::span<const YuzuSessionAction> actions;
    std::span<const YuzuSessionCollector> collectors;
    std::span<const char* const> storage_keys;
};

/// The session tables of a descriptor, empty below ABI v5: an ABI 1-4 descriptor ends before these
/// fields, so they are never read. Each table is cut one past its limit, so a walk stays bounded
/// and validate_session_declarations() still sees that it was too long.
[[nodiscard]] inline SessionDeclarations session_declarations(const YuzuPluginDescriptor* desc) {
    SessionDeclarations d;
    if (desc == nullptr || desc->abi_version < 5)
        return d;
    if (desc->session_actions)
        d.actions = {desc->session_actions,
                     (std::min)(desc->session_action_count, kMaxSessionActions + 1)};
    if (desc->session_collectors)
        d.collectors = {desc->session_collectors,
                        (std::min)(desc->session_collector_count, kMaxSessionCollectors + 1)};
    if (desc->session_storage_keys) {
        std::size_t n = 0;
        while (n <= kMaxSessionStorageKeys && desc->session_storage_keys[n] != nullptr)
            ++n;
        d.storage_keys = {desc->session_storage_keys, n};
    }
    return d;
}

/// True when a table entry applies to this host's OS.
[[nodiscard]] inline bool has_host_session_entry(const SessionDeclarations& d) {
    const auto here = [](const auto& entry) { return (entry.os_mask & kHostSessionOs) != 0; };
    return std::ranges::any_of(d.actions, here) || std::ranges::any_of(d.collectors, here);
}

[[nodiscard]] inline const YuzuSessionAction*
find_session_action(const SessionDeclarations& d, std::string_view action, std::uint32_t os_bit) {
    for (const auto& a : d.actions)
        if ((a.os_mask & os_bit) != 0 && a.action != nullptr && action == a.action)
            return &a;
    return nullptr;
}

/// A collector no session action names as its `deferred_collector` is a standing collector: it is
/// not started by a command but switched on and off by its cancel action, and its result action
/// reads what its slices stored.
[[nodiscard]] inline bool is_standing_collector(const SessionDeclarations& d,
                                                const YuzuSessionCollector& collector) {
    return !std::ranges::any_of(d.actions, [&collector](const auto& a) {
        return a.deferred_collector != nullptr &&
               std::string_view{a.deferred_collector} == collector.name;
    });
}

/// The collector of this OS whose result or cancel action is `action`, or nullptr.
[[nodiscard]] inline const YuzuSessionCollector*
find_collector_for_action(const SessionDeclarations& d, std::string_view action,
                          std::uint32_t os_bit) {
    for (const auto& c : d.collectors)
        if ((c.os_mask & os_bit) != 0 &&
            ((c.result_action != nullptr && action == c.result_action) ||
             (c.cancel_action != nullptr && action == c.cancel_action)))
            return &c;
    return nullptr;
}

/// Why a descriptor's session tables are not acceptable, or nullopt. Names are unique and no action
/// has two roles on one OS, so decide_route() never depends on table order. The text is fixed: it
/// echoes nothing the plugin supplied.
[[nodiscard]] inline std::optional<std::string>
validate_session_declarations(const YuzuPluginDescriptor* desc) {
    if (desc == nullptr || desc->abi_version < 5)
        return std::nullopt;
    if ((desc->session_action_count != 0 && desc->session_actions == nullptr) ||
        (desc->session_collector_count != 0 && desc->session_collectors == nullptr))
        return "a table is null but its count is not zero";
    const SessionDeclarations d = session_declarations(desc);
    if (d.actions.size() > kMaxSessionActions)
        return "more than 32 session actions";
    if (d.collectors.size() > kMaxSessionCollectors)
        return "more than 8 session collectors";
    if (d.storage_keys.size() > kMaxSessionStorageKeys)
        return "more than 16 session storage keys";

    constexpr std::uint32_t kAllOs =
        YUZU_SESSION_OS_LINUX | YUZU_SESSION_OS_MACOS | YUZU_SESSION_OS_WINDOWS;
    const auto named = [](const char* s) { return s != nullptr && is_valid_plugin_name(s); };
    const auto listed = [desc](std::string_view name) {
        for (auto a = desc->actions; a != nullptr && *a != nullptr; ++a)
            if (name == *a)
                return true;
        return false;
    };

    for (const char* key : d.storage_keys)
        if (!named(key))
            return "a session storage key is not an identifier";

    for (std::size_t i = 0; i < d.actions.size(); ++i) {
        const auto& a = d.actions[i];
        if (!named(a.action))
            return "a session action name is not an identifier";
        if (!listed(a.action))
            return "a session action is not in actions[]";
        if ((a.os_mask & ~kAllOs) != 0)
            return "a session action has an unknown os_mask bit";
        if (a.deadline_seconds > kMaxSessionDeadlineSeconds)
            return "a session action deadline is over 3600 seconds";
        for (std::size_t j = 0; j < i; ++j)
            if ((d.actions[j].os_mask & a.os_mask) != 0 &&
                std::string_view{d.actions[j].action} == a.action)
                return "two entries declare one action for the same OS";
    }

    const auto flagged = [&d](std::string_view name) {
        return std::ranges::any_of(d.actions,
                                   [name](const auto& a) { return name == a.action; });
    };
    for (std::size_t i = 0; i < d.collectors.size(); ++i) {
        const auto& c = d.collectors[i];
        if (!named(c.name))
            return "a collector name is not an identifier";
        if (c.run == nullptr)
            return "a collector has no run function";
        if ((c.os_mask & ~kAllOs) != 0)
            return "a collector has an unknown os_mask bit";
        if (!named(c.result_action) || !listed(c.result_action) || flagged(c.result_action))
            return "a result action must be in actions[] and not a session action";
        if (c.cancel_action != nullptr &&
            (!named(c.cancel_action) || !listed(c.cancel_action) || flagged(c.cancel_action) ||
             std::string_view{c.cancel_action} == c.result_action))
            return "a cancel action must be in actions[], not a session action and not the result "
                   "action";
        for (std::size_t j = 0; j < i; ++j) {
            const auto& other = d.collectors[j];
            if (std::string_view{other.name} == c.name)
                return "two collectors share a name";
            if ((other.os_mask & c.os_mask) == 0)
                continue;
            const auto taken = [&other](const char* action) {
                return action != nullptr &&
                       (std::string_view{action} == other.result_action ||
                        (other.cancel_action != nullptr &&
                         std::string_view{action} == other.cancel_action));
            };
            if (taken(c.result_action) || taken(c.cancel_action))
                return "two collectors on one OS share a result or cancel action";
        }
    }

    for (const auto& c : d.collectors)
        if (c.cancel_action == nullptr && is_standing_collector(d, c))
            return "a standing collector needs a switch action";

    for (const auto& a : d.actions) {
        if (a.deferred_collector == nullptr)
            continue;
        const auto it = std::ranges::find_if(d.collectors, [&a](const auto& c) {
            return std::string_view{c.name} == a.deferred_collector;
        });
        if (it == d.collectors.end())
            return "a deferred_collector names no declared collector";
        if ((a.os_mask & ~it->os_mask) != 0)
            return "a deferred_collector does not cover its action's OS";
    }
    return std::nullopt;
}

// ── Routing ──────────────────────────────────────────────────────────────────

/// Who is asking to run an action. Passed as an argument, never process state.
enum class RouteMode { daemon, helper };

enum class RouteKind {
    in_process,       ///< call the plugin here
    session_call,     ///< run it in the target sessions now
    session_defer,    ///< collect an answer within a window
    stream_result,    ///< read what a collector gathered
    stream_cancel,    ///< withdraw a pending collection
    bad_request,      ///< an answer window on an action that cannot take one
    refuse_unflagged, ///< a helper runs session actions only
};

/// The daemon never runs a session action of this OS itself; a helper runs nothing else.
[[nodiscard]] inline RouteKind decide_route(const YuzuPluginDescriptor* desc,
                                            std::string_view action, bool has_window_param,
                                            std::uint32_t host_os_bit, RouteMode mode) {
    const SessionDeclarations d = session_declarations(desc);
    const YuzuSessionAction* flagged = find_session_action(d, action, host_os_bit);
    if (mode != RouteMode::daemon)
        return flagged ? RouteKind::in_process : RouteKind::refuse_unflagged;
    for (const auto& c : d.collectors) {
        if ((c.os_mask & host_os_bit) == 0)
            continue;
        if (c.result_action != nullptr && action == c.result_action)
            return RouteKind::stream_result;
        if (c.cancel_action != nullptr && action == c.cancel_action)
            return RouteKind::stream_cancel;
    }
    if (flagged == nullptr)
        return RouteKind::in_process;
    if (!has_window_param)
        return RouteKind::session_call;
    return flagged->deferred_collector ? RouteKind::session_defer : RouteKind::bad_request;
}

/// What the bridge, or the host in its place, answers: output rows and the typed result.
struct RouteReply {
    int rc{1};
    std::vector<std::string> lines;
    YuzuResultStatus status{YUZU_RESULT_STATUS_UNAVAILABLE};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_PARTIAL};
    std::string provenance;
};

[[nodiscard]] inline RouteReply error_reply(std::string_view message, YuzuResultStatus status,
                                            YuzuResultCompleteness completeness,
                                            std::string provenance) {
    return {1, {"status|error|" + std::string{message}}, status, completeness,
            std::move(provenance)};
}

[[nodiscard]] inline RouteReply not_reachable_reply(std::string provenance) {
    return {1, {"status|not_reachable"}, YUZU_RESULT_STATUS_UNAVAILABLE,
            YUZU_RESULT_COMPLETENESS_PARTIAL, std::move(provenance)};
}

/// The answer to a route nobody runs, or nullopt when `kind` is one to run.
[[nodiscard]] inline std::optional<RouteReply> refusal_for(RouteKind kind) {
    if (kind == RouteKind::bad_request)
        return error_reply("answer_window_minutes is not accepted by this action",
                           YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL,
                           "bridge:bad_request");
    if (kind == RouteKind::refuse_unflagged)
        return error_reply("not a session action", YUZU_RESULT_STATUS_UNAVAILABLE,
                           YUZU_RESULT_COMPLETENESS_PARTIAL, "bridge:not_a_session_action");
    return std::nullopt;
}

// ── Targets ──────────────────────────────────────────────────────────────────

/// One active signed-in session.
struct SessionTarget {
    std::uint32_t session_id{0};
    std::string account; ///< DOMAIN\name, resolved by the daemon
    /// The account's OS identity: a SID on Windows, `uid:<decimal>` on macOS and Linux; empty when it
    /// could not be established.
    std::string user_key;
};

enum class ListingState { usable, unavailable, too_many };

struct SessionListing;

/// Signed-in sessions that are not the ones `SessionListing::targets` names (macOS: a user who is not on the
/// console). A call reaches one only when it names that account, so a listing can be filled but not walked:
/// select_targets is the one reader, and a survey or a relist has no way to reach them.
class BackgroundTargets {
public:
    void add(SessionTarget target) { items_.push_back(std::move(target)); }

private:
    std::vector<SessionTarget> items_;
    friend std::expected<std::vector<SessionTarget>, std::string>
    select_targets(const SessionListing& listing, std::string_view session_user, bool allow_background);
};

struct SessionListing {
    ListingState state{ListingState::unavailable};
    std::vector<SessionTarget> targets;
    BackgroundTargets background; ///< Windows and Linux leave it empty
};

// ── The uid account key (macOS and Linux) ────────────────────────────────────

[[nodiscard]] inline std::string user_key_of_uid(std::uint32_t uid) {
    return std::format("uid:{}", uid);
}

/// The uid a key names: `uid:` and then decimal digits only (no sign, no leading zero, no trailing
/// byte) that fit in 32 bits. Anything else, a stored or hostile text included, names no uid. Root
/// (`uid:0`) is spelled by user_key_of_uid but names no session, so it is refused here too.
[[nodiscard]] inline std::optional<std::uint32_t> uid_of_user_key(std::string_view key) {
    constexpr std::string_view prefix = "uid:";
    if (!key.starts_with(prefix))
        return std::nullopt;
    const std::string_view digits = key.substr(prefix.size());
    if (digits.empty() || (digits.size() > 1 && digits.front() == '0') ||
        !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; }))
        return std::nullopt;
    std::uint32_t uid = 0;
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), uid);
    if (ec != std::errc{} || end != digits.data() + digits.size() || uid == 0)
        return std::nullopt;
    return uid;
}

/// ASCII case folding only. Where account names are case-insensitive (Windows), a name that differs only in the
/// case of a non-ASCII letter does not match, so that user is reported not reachable. Where they are
/// case-sensitive (Linux), `alice` also reaches `Alice`.
[[nodiscard]] inline bool same_account(std::string_view a, std::string_view b) {
    const auto fold = [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    };
    return std::ranges::equal(a, b, {}, fold, fold);
}

/// The sessions a call reaches: every one in `targets`, or, when `session_user` is not empty, those of
/// that account in `targets` and, when `allow_background`, in `background`. A call that names nobody
/// never reaches `background`, and neither does a call whose action is a survey. The error is the
/// refusal text when there are too many to reach.
[[nodiscard]] inline std::expected<std::vector<SessionTarget>, std::string>
select_targets(const SessionListing& listing, std::string_view session_user,
               bool allow_background = false) {
    std::vector<SessionTarget> out;
    for (const auto& t : listing.targets)
        if (session_user.empty() || same_account(t.account, session_user))
            out.push_back(t);
    if (allow_background && !session_user.empty() && listing.state == ListingState::usable)
        for (const auto& t : listing.background.items_)
            if (same_account(t.account, session_user))
                out.push_back(t);
    if (listing.state == ListingState::too_many || out.size() > kMaxCallSessions)
        return std::unexpected("too many sessions (limit 32)");
    return out;
}

// ── The answer of a call ─────────────────────────────────────────────────────

enum class TargetOutcome { result, not_reachable, busy, timeout, failed };

struct TargetReport {
    SessionTarget target;
    TargetOutcome outcome{TargetOutcome::not_reachable};
    std::string provenance;
    std::string error; ///< outcome failed: the status|error text
    // outcome result only: what the helper reported, already clamped and sanitised.
    int rc{1};
    YuzuResultStatus status{YUZU_RESULT_STATUS_UNDECLARED};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_UNKNOWN};
    bool truncated{false};
    std::size_t dropped_lines{0};
    std::vector<std::string> lines;
};

struct TargetEffect {
    int rc{1};
    YuzuResultStatus status{YUZU_RESULT_STATUS_UNAVAILABLE};
    YuzuResultCompleteness completeness{YUZU_RESULT_COMPLETENESS_PARTIAL};
    std::string provenance;
};

/// One target's typed result. Lost output is never OK (as the host's own apply_output_drop): a
/// truncated or filtered result is CONSTRAINED + PARTIAL, and a worse reported status stands.
[[nodiscard]] inline TargetEffect effective_result(const TargetReport& r) {
    if (r.outcome == TargetOutcome::timeout)
        return {1, YUZU_RESULT_STATUS_CONSTRAINED, YUZU_RESULT_COMPLETENESS_PARTIAL, r.provenance};
    if (r.outcome != TargetOutcome::result)
        return {1, YUZU_RESULT_STATUS_UNAVAILABLE, YUZU_RESULT_COMPLETENESS_PARTIAL, r.provenance};
    TargetEffect e{r.rc, r.status, r.completeness, r.provenance};
    if (r.truncated || r.dropped_lines != 0) {
        if (e.status != YUZU_RESULT_STATUS_UNAVAILABLE &&
            e.status != YUZU_RESULT_STATUS_PERMISSION_DENIED)
            e.status = YUZU_RESULT_STATUS_CONSTRAINED;
        e.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
        if (e.provenance.empty())
            e.provenance = "bridge:output_dropped";
    }
    return e;
}

/// The output of a call: for each target the daemon's user| and session| rows, then its rows; and
/// one typed result that keeps every adverse flag.
[[nodiscard]] inline RouteReply compose_call_output(std::span<const TargetReport> reports) {
    if (reports.empty())
        return not_reachable_reply("bridge:no_session");
    RouteReply out;
    out.rc = 0;
    std::vector<TargetEffect> effects;
    for (const auto& r : reports) {
        out.lines.push_back("user|" + yuzu::shared::session_wire::printable_text(r.target.account));
        out.lines.push_back("session|" + std::to_string(r.target.session_id));
        switch (r.outcome) {
        case TargetOutcome::result:
            out.lines.insert(out.lines.end(), r.lines.begin(), r.lines.end());
            break;
        case TargetOutcome::not_reachable:
            out.lines.emplace_back("status|not_reachable");
            break;
        case TargetOutcome::busy:
            out.lines.emplace_back("status|busy");
            break;
        case TargetOutcome::timeout:
            out.lines.emplace_back("status|timeout");
            break;
        case TargetOutcome::failed:
            out.lines.push_back("status|error|" + r.error);
            break;
        }
        effects.push_back(effective_result(r));
        if (effects.back().rc != 0)
            out.rc = 1;
    }

    const TargetEffect& first = effects.front();
    const auto every = [&effects](auto pred) { return std::ranges::all_of(effects, pred); };
    out.status = first.status;
    out.completeness = first.completeness;
    out.provenance = every([&](const auto& e) { return e.provenance == first.provenance; })
                         ? first.provenance
                         : std::string{};
    if (effects.size() == 1) {
        out.rc = first.rc;
        return out;
    }
    // One shared pair (every target unreachable included: UNAVAILABLE + PARTIAL) stands.
    if (every([&](const auto& e) {
            return e.status == first.status && e.completeness == first.completeness;
        }))
        return out;
    if (every([](const auto& e) {
            return (e.status == YUZU_RESULT_STATUS_OK ||
                    e.status == YUZU_RESULT_STATUS_UNDECLARED) &&
                   e.completeness != YUZU_RESULT_COMPLETENESS_PARTIAL;
        })) {
        out.status = YUZU_RESULT_STATUS_UNDECLARED;
        out.completeness = every([](const auto& e) {
            return e.completeness == YUZU_RESULT_COMPLETENESS_FULL;
        })
                               ? YUZU_RESULT_COMPLETENESS_FULL
                               : YUZU_RESULT_COMPLETENESS_UNKNOWN;
        return out;
    }
    out.status = YUZU_RESULT_STATUS_CONSTRAINED;
    out.completeness = YUZU_RESULT_COMPLETENESS_PARTIAL;
    out.provenance = "bridge:mixed";
    return out;
}

} // namespace yuzu::agent
